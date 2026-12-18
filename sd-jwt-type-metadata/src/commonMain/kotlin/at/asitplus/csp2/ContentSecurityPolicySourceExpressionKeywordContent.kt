@file:OptIn(kotlin.experimental.ExperimentalObjCName::class)

package at.asitplus.csp2

import kotlin.native.ObjCName

enum class ContentSecurityPolicySourceExpressionKeywordContent {
    self,

    // Hyphens are not valid in Objective-C names; the Kotlin name stays the CSP keyword
    @ObjCName("unsafeInline")
    `unsafe-inline`,

    @ObjCName("unsafeEval")
    `unsafe-eval`,
}
