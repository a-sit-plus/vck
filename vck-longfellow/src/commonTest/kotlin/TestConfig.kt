import at.asitplus.wallet.lib.LibraryInitializer
import de.infix.testBalloon.framework.core.TestSession

class TestConfig : TestSession() {
    init {
        LibraryInitializer.installSignum()
    }
}
