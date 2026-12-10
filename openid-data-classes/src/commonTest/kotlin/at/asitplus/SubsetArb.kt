package at.asitplus

import io.kotest.property.Arb
import io.kotest.property.arbitrary.arbitrary
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.shuffle

/**
 * A subset of [values] with a size in [sizes]. Unlike `Arb.set` of `Arb.element`, which gives up after ten samples per
 * element if it doesn't draw enough distinct ones, e.g. all of four [values], it never runs out of samples.
 */
internal fun <T> subsetOf(values: List<T>, sizes: IntRange): Arb<Set<T>> = arbitrary {
    Arb.shuffle(values).bind().take(Arb.int(sizes).bind()).toSet()
}
