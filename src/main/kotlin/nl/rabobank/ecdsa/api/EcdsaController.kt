package nl.rabobank.ecdsa.api

import nl.rabobank.ecdsa.service.KeyVault
import org.springframework.stereotype.Controller
import org.springframework.ui.Model
import org.springframework.ui.set
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestParam
import kotlin.system.measureTimeMillis
import kotlin.time.Duration.Companion.milliseconds

@Controller
class EcdsaController(val keyVault: KeyVault) {

    @GetMapping("/")
    fun home(model: Model): String {
        model.addAttribute("result")
        model.addAttribute("time")
        return "index"
    }

    @PostMapping("/geneckey")
    fun genEcKey(@RequestParam keyId: String, model: Model): String {
        val time = measureTimeMillis {
            val jwk = keyVault.generateEcKeyPair(keyId)
            model["result"] = "Generated EC Key Pair: $jwk"
        }
        model["time"] = "Time in millis: ${time.milliseconds}"
        return "index"
    }

    @PostMapping("/genecdsa")
    fun genEcdsa(@RequestParam keyId: String, @RequestParam message: String, model: Model): String {
        val time = measureTimeMillis {
            val jws = keyVault.generateEcdsaSignature(keyId, message)
            model["result"] = "Generated ECDSA signature: $jws"
        }
        model["time"] = "Time in millis: ${time.milliseconds}"
        return "index"
    }

    @PostMapping("/verifyecdsa")
    fun verifyEcdsa(@RequestParam keyId: String, @RequestParam jws: String, model: Model): String {
        val time = measureTimeMillis {
            val result = keyVault.verifyEcdsaSignature(keyId, jws)
            model["result"] = "Generated ECDSA signature: $result"
        }
        model["time"] = "Time in millis: ${time.milliseconds}"
        return "index"
    }

    @PostMapping("/genrsakey")
    fun genRsaKey(@RequestParam keyId: String, model: Model): String {
        val time = measureTimeMillis {
            val jwk = keyVault.generateRsaKeyPair(keyId)
            model["result"] = "Generated RSA Key Pair: $jwk"
        }
        model["time"] = "Time in millis: ${time.milliseconds}"
        return "index"
    }

    @PostMapping("/genrsasig")
    fun genRsaSig(@RequestParam keyId: String, @RequestParam message: String, model: Model): String {
        val time = measureTimeMillis {
            val jws = keyVault.generateRsaSignature(keyId, message)
            model["result"] = "Generated RSA signature: $jws"
        }
        model["time"] = "Time in millis: ${time.milliseconds}"
        return "index"
    }

    @PostMapping("/verifyrsasig")
    fun verifyRsaSig(@RequestParam keyId: String, @RequestParam jws: String, model: Model): String {
        val time = measureTimeMillis {
            val result = keyVault.verifyRsaSignature(keyId, jws)
            model["result"] = "Verified RSA signature: $result"
        }
        model["time"] = "Time in millis: ${time.milliseconds}"
        return "index"
    }

    @GetMapping("/publickey")
    fun getPublicKey(@RequestParam keyId: String, model: Model): String {
        val result = keyVault.getKey(keyId)?.toPublicJWK().toString()
        model["result"] = "Public key: $result"
        return "index"
    }
}
