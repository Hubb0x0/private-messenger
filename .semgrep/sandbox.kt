// SPDX-License-Identifier: AGPL-3.0-only
// Cas de test de la règle `sandbox-is-self-contained` (jamais compilé).
package app.privatemessenger.sandbox

fun leak(context: android.content.Context) {
    // ruleid: sandbox-is-self-contained
    val model = app.privatemessenger.AppModel::class
    // ruleid: sandbox-is-self-contained
    val dir = context.filesDir
    // ruleid: sandbox-is-self-contained
    val core = uniffi.pm_ffi.AttachmentType.IMAGE
    // ok: sandbox-is-self-contained
    val bitmap = android.graphics.BitmapFactory.Options()
}
