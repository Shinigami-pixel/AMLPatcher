package com.amlpatcher.app

import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

class ZipEntryInfo(
    val name: String,
    val flags: Int,
    val method: Int,
    val time: Int,
    val date: Int,
    val crc: Long,
    val csize: Long,
    val usize: Long,
    val madeBy: Int,
    val internalAttrs: Int,
    val externalAttrs: Long,
    val localOffset: Long
)

private class RangeInput(
    private val raf: RandomAccessFile,
    private var pos: Long,
    private var remaining: Long
) : InputStream() {
    override fun read(): Int {
        val b = ByteArray(1)
        val n = read(b, 0, 1)
        return if (n <= 0) -1 else b[0].toInt() and 0xFF
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (remaining <= 0L) return -1
        val want = minOf(len.toLong(), remaining).toInt()
        raf.seek(pos)
        val n = raf.read(b, off, want)
        if (n <= 0) return -1
        pos += n
        remaining -= n
        return n
    }
}

/** Reads the central directory of a ZIP/APK (no ZIP64). */
class ZipSource(val file: File) : AutoCloseable {
    private val raf = RandomAccessFile(file, "r")
    val entries: List<ZipEntryInfo> = readEntries()

    private fun readEntries(): List<ZipEntryInfo> {
        val len = raf.length()
        val tailLen = minOf(len, 65557L).toInt()
        val tail = ByteArray(tailLen)
        raf.seek(len - tailLen)
        raf.readFully(tail)
        var eocd = -1
        var i = tailLen - 22
        while (i >= 0) {
            if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4b.toByte() &&
                tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
            ) {
                eocd = i
                break
            }
            i--
        }
        if (eocd < 0) throw IllegalStateException("${file.name} is not a valid APK/ZIP")
        val t = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        val total = t.getShort(eocd + 10).toInt() and 0xFFFF
        val cdSize = t.getInt(eocd + 12).toLong() and 0xFFFFFFFFL
        val cdOff = t.getInt(eocd + 16).toLong() and 0xFFFFFFFFL
        if (total == 0xFFFF || cdOff == 0xFFFFFFFFL || cdSize == 0xFFFFFFFFL) {
            throw IllegalStateException("ZIP64 archives are not supported")
        }
        val cd = ByteArray(cdSize.toInt())
        raf.seek(cdOff)
        raf.readFully(cd)
        val c = ByteBuffer.wrap(cd).order(ByteOrder.LITTLE_ENDIAN)
        val list = ArrayList<ZipEntryInfo>(total)
        var p = 0
        for (n in 0 until total) {
            if (c.getInt(p) != 0x02014b50) throw IllegalStateException("corrupt central directory")
            val madeBy = c.getShort(p + 4).toInt() and 0xFFFF
            val flags = c.getShort(p + 8).toInt() and 0xFFFF
            val method = c.getShort(p + 10).toInt() and 0xFFFF
            val time = c.getShort(p + 12).toInt() and 0xFFFF
            val date = c.getShort(p + 14).toInt() and 0xFFFF
            val crc = c.getInt(p + 16).toLong() and 0xFFFFFFFFL
            val csize = c.getInt(p + 20).toLong() and 0xFFFFFFFFL
            val usize = c.getInt(p + 24).toLong() and 0xFFFFFFFFL
            val nameLen = c.getShort(p + 28).toInt() and 0xFFFF
            val extraLen = c.getShort(p + 30).toInt() and 0xFFFF
            val commentLen = c.getShort(p + 32).toInt() and 0xFFFF
            val intAttrs = c.getShort(p + 36).toInt() and 0xFFFF
            val extAttrs = c.getInt(p + 38).toLong() and 0xFFFFFFFFL
            val localOff = c.getInt(p + 42).toLong() and 0xFFFFFFFFL
            val name = String(cd, p + 46, nameLen, Charsets.UTF_8)
            list.add(
                ZipEntryInfo(
                    name, flags, method, time, date, crc, csize, usize,
                    madeBy, intAttrs, extAttrs, localOff
                )
            )
            p += 46 + nameLen + extraLen + commentLen
        }
        return list
    }

    private fun dataOffset(e: ZipEntryInfo): Long {
        val h = ByteArray(30)
        raf.seek(e.localOffset)
        raf.readFully(h)
        val b = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN)
        if (b.getInt(0) != 0x04034b50) throw IllegalStateException("corrupt local header for ${e.name}")
        val nameLen = b.getShort(26).toInt() and 0xFFFF
        val extraLen = b.getShort(28).toInt() and 0xFFFF
        return e.localOffset + 30 + nameLen + extraLen
    }

    fun openStream(e: ZipEntryInfo): InputStream {
        val raw = RangeInput(raf, dataOffset(e), e.csize)
        return if (e.method == 0) raw else InflaterInputStream(raw, Inflater(true))
    }

    fun extractTo(e: ZipEntryInfo, dest: File) {
        openStream(e).use { ins ->
            FileOutputStream(dest).use { ins.copyTo(it) }
        }
    }

    fun copyRaw(e: ZipEntryInfo, out: OutputStream) {
        raf.seek(dataOffset(e))
        var left = e.csize
        val buf = ByteArray(65536)
        while (left > 0L) {
            val n = raf.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
            if (n < 0) throw EOFException("unexpected end of ${file.name}")
            out.write(buf, 0, n)
            left -= n
        }
    }

    override fun close() {
        raf.close()
    }
}

/** Writes a ZIP/APK, keeping stored entries aligned (4 bytes, 16 KB for .so). */
class ZipWriter(file: File) : AutoCloseable {
    private class Rec(
        val name: ByteArray,
        val flags: Int,
        val method: Int,
        val time: Int,
        val date: Int,
        val crc: Long,
        val csize: Long,
        val usize: Long,
        val madeBy: Int,
        val intAttrs: Int,
        val extAttrs: Long,
        val offset: Long
    )

    private val out = BufferedOutputStream(FileOutputStream(file), 1 shl 16)
    private var pos = 0L
    private val recs = ArrayList<Rec>()

    private fun put(bytes: ByteArray) {
        out.write(bytes)
        pos += bytes.size
    }

    private val sink = object : OutputStream() {
        override fun write(b: Int) {
            out.write(b)
            pos += 1
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            out.write(b, off, len)
            pos += len
        }
    }

    private fun writeEntry(
        name: String, flags: Int, method: Int, time: Int, date: Int,
        crc: Long, csize: Long, usize: Long, madeBy: Int, intAttrs: Int, extAttrs: Long,
        body: (OutputStream) -> Unit
    ) {
        val nameBytes = name.toByteArray(Charsets.UTF_8)
        val align = if (method == 0) (if (name.endsWith(".so")) 16384 else 4) else 1
        var pad = 0
        if (align > 1) {
            val r = ((pos + 30 + nameBytes.size) % align).toInt()
            if (r != 0) pad = align - r
            if (pad in 1..3) pad += align
        }
        val hdr = ByteBuffer.allocate(30 + nameBytes.size + pad).order(ByteOrder.LITTLE_ENDIAN)
        hdr.putInt(0x04034b50)
        hdr.putShort(20)
        hdr.putShort((flags and 0x0800).toShort())
        hdr.putShort(method.toShort())
        hdr.putShort(time.toShort())
        hdr.putShort(date.toShort())
        hdr.putInt(crc.toInt())
        hdr.putInt(csize.toInt())
        hdr.putInt(usize.toInt())
        hdr.putShort(nameBytes.size.toShort())
        hdr.putShort(pad.toShort())
        hdr.put(nameBytes)
        if (pad > 0) {
            hdr.putShort(0xD935.toShort())
            hdr.putShort((pad - 4).toShort())
            // the remaining pad - 4 bytes stay zero
        }
        val offset = pos
        put(hdr.array())
        body(sink)
        if (pos > 0xFFFFFFF0L) throw IllegalStateException("output is larger than 4 GB")
        recs.add(
            Rec(
                nameBytes, flags and 0x0800, method, time, date, crc, csize, usize,
                madeBy, intAttrs, extAttrs, offset
            )
        )
    }

    fun addRaw(src: ZipSource, e: ZipEntryInfo) {
        writeEntry(
            e.name, e.flags, e.method, e.time, e.date, e.crc, e.csize, e.usize,
            e.madeBy, e.internalAttrs, e.externalAttrs
        ) { src.copyRaw(e, it) }
    }

    fun addData(name: String, bytes: ByteArray, stored: Boolean, template: ZipEntryInfo?) {
        val crc32 = CRC32()
        crc32.update(bytes)
        val data = if (stored) bytes else deflate(bytes)
        writeEntry(
            name, 0x0800, if (stored) 0 else 8,
            template?.time ?: 0, template?.date ?: 0x21,
            crc32.value, data.size.toLong(), bytes.size.toLong(),
            template?.madeBy ?: 20, 0, template?.externalAttrs ?: 0L
        ) { it.write(data) }
    }

    private fun deflate(data: ByteArray): ByteArray {
        val d = Deflater(6, true)
        d.setInput(data)
        d.finish()
        val bos = ByteArrayOutputStream(data.size / 2 + 64)
        val buf = ByteArray(65536)
        while (!d.finished()) {
            val n = d.deflate(buf)
            bos.write(buf, 0, n)
        }
        d.end()
        return bos.toByteArray()
    }

    override fun close() {
        if (recs.size >= 0xFFFF) throw IllegalStateException("too many entries")
        val cdStart = pos
        for (r in recs) {
            val b = ByteBuffer.allocate(46 + r.name.size).order(ByteOrder.LITTLE_ENDIAN)
            b.putInt(0x02014b50)
            b.putShort(r.madeBy.toShort())
            b.putShort(20)
            b.putShort(r.flags.toShort())
            b.putShort(r.method.toShort())
            b.putShort(r.time.toShort())
            b.putShort(r.date.toShort())
            b.putInt(r.crc.toInt())
            b.putInt(r.csize.toInt())
            b.putInt(r.usize.toInt())
            b.putShort(r.name.size.toShort())
            b.putShort(0)
            b.putShort(0)
            b.putShort(0)
            b.putShort(r.intAttrs.toShort())
            b.putInt(r.extAttrs.toInt())
            b.putInt(r.offset.toInt())
            b.put(r.name)
            put(b.array())
        }
        val cdSize = pos - cdStart
        val e = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN)
        e.putInt(0x06054b50)
        e.putShort(0)
        e.putShort(0)
        e.putShort(recs.size.toShort())
        e.putShort(recs.size.toShort())
        e.putInt(cdSize.toInt())
        e.putInt(cdStart.toInt())
        e.putShort(0)
        put(e.array())
        out.flush()
        out.close()
    }
}
