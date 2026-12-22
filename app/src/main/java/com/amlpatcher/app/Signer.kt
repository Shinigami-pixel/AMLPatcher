package com.amlpatcher.app

import android.content.Context
import com.android.apksig.ApkSigner
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date

/** Signs APKs with a key that is generated once on this device and kept private. */
object Signer {

    private fun keyFile(ctx: Context) = File(ctx.filesDir, "sign.key")
    private fun certFile(ctx: Context) = File(ctx.filesDir, "sign.crt")

    private fun ensureKey(ctx: Context) {
        if (keyFile(ctx).exists() && certFile(ctx).exists()) return
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        val kp = kpg.generateKeyPair()
        val now = System.currentTimeMillis()
        val name = X500Name("CN=AML Patcher")
        val builder = JcaX509v3CertificateBuilder(
            name,
            BigInteger.valueOf(now),
            Date(now - 86_400_000L),
            Date(now + 30L * 365L * 86_400_000L),
            name,
            kp.public
        )
        val contentSigner = JcaContentSignerBuilder("SHA256withRSA").build(kp.private)
        val cert = JcaX509CertificateConverter().getCertificate(builder.build(contentSigner))
        keyFile(ctx).writeBytes(kp.private.encoded)
        certFile(ctx).writeBytes(cert.encoded)
    }

    fun sign(ctx: Context, input: File, output: File) {
        ensureKey(ctx)
        val key: PrivateKey = KeyFactory.getInstance("RSA")
            .generatePrivate(PKCS8EncodedKeySpec(keyFile(ctx).readBytes()))
        val cert = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(certFile(ctx).readBytes())) as X509Certificate
        val signerConfig = ApkSigner.SignerConfig.Builder("AMLPatcher", key, listOf(cert)).build()
        if (output.exists()) output.delete()
        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(input)
            .setOutputApk(output)
            .setMinSdkVersion(24)
            .setV1SigningEnabled(false)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .build()
            .sign()
    }
}
