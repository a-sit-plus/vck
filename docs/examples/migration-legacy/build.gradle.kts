// The VC-K 9.0 examples of the migration guide, compiled and run against the released 9.0.0 from Maven Central.
// The JVM is enough: none of the examples needs Android or iOS API.
plugins {
    kotlin("jvm") version "2.4.10"
    id("de.infix.testBalloon") version "1.1.0"
}

val vckVersion = "9.0.0"

kotlin {
    jvmToolchain(17)
}

dependencies {
    testImplementation("at.asitplus.wallet:vck:$vckVersion")
    testImplementation("at.asitplus.wallet:vck-openid:$vckVersion")
    testImplementation("de.infix.testBalloon:testBalloon-framework-core:1.1.0")
    testImplementation("io.kotest:kotest-assertions-core:6.0.4")
}
