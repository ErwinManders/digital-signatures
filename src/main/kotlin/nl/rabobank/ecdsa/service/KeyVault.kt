package nl.rabobank.ecdsa.service

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import org.springframework.stereotype.Service


@Service
class KeyVault {
    private val keyVault = HashMap<String, JWK>()

    fun getKey(keyID: String): JWK? {
        return keyVault[keyID]
    }

    fun generateEcKeyPair(keyID: String): ECKey {
        val ecJWK: ECKey = ECKeyGenerator(Curve.P_256)
            .keyID(keyID)
            .generate()
        keyVault[keyID] = ecJWK
        return ecJWK
    }

    fun generateRsaKeyPair(keyID: String): RSAKey  {
        val rsaJWK: RSAKey = RSAKeyGenerator(3072)
            .keyID(keyID)
            .generate()
        keyVault[keyID] = rsaJWK
        return rsaJWK
    }

    fun generateEcdsaSignature(keyID: String, message: String): String {
        val jwk = keyVault [keyID]
        val signer: JWSSigner = ECDSASigner(jwk as ECKey)

        val header = JWSHeader.Builder(JWSAlgorithm.ES256)
            .keyID(jwk.keyID)
            .build()

        val payload = Payload(message)
        val jws = JWSObject(header, payload)
        jws.sign(signer)
        return jws.serialize()
    }

    fun generateRsaSignature(keyID: String, message: String): String {
        val jwk = keyVault [keyID]
        val signer: JWSSigner = RSASSASigner(jwk as RSAKey)

        val header = JWSHeader.Builder(JWSAlgorithm.RS256)
            .keyID(jwk.keyID)
            .build()

        val payload = Payload(message)
        val jws = JWSObject(header, payload)
        jws.sign(signer)
        return jws.serialize()
    }

    fun verifyEcdsaSignature(keyID: String, jws: String): Boolean {
        val jws = JWSObject.parse(jws)

        val jwk = keyVault [keyID]
        val verifier = ECDSAVerifier(jwk?.toPublicJWK() as ECKey)

        return jws.verify(verifier)
    }

    fun verifyRsaSignature(keyID: String, jws: String): Boolean {
        val jws = JWSObject.parse(jws)

        val jwk = keyVault [keyID]
        val verifier = RSASSAVerifier(jwk?.toPublicJWK() as RSAKey)

        return jws.verify(verifier)
    }

}