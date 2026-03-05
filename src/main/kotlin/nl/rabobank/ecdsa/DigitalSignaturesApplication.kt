package nl.rabobank.ecdsa

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.runApplication

@SpringBootApplication
class DigitalSignaturesApplication

fun main(args: Array<String>) {
	runApplication<DigitalSignaturesApplication>(*args)
}
