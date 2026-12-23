// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.unit.dp

/** Icônes au trait, dessinées pour cette application (grille de 24). Aucune bibliothèque d'icônes. */
internal object AppIcons {
    private fun icon(name: String, path: String, width: Float = 1.8f): ImageVector =
        ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f).addPath(
            pathData = addPathNodes(path),
            stroke = SolidColor(Color.Black),
            strokeLineWidth = width,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
        ).build()

    private const val CIRCLE = "M12 4a8 8 0 1 0 0 16a8 8 0 1 0 0 -16"

    val Back = icon("back", "M19 12H5M11 6l-6 6l6 6")
    val Close = icon("close", "M6 6l12 12M18 6L6 18")
    val Lock = icon("lock", "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3M12 14.5v2")
    val Refresh = icon("refresh", "M19 9a7.5 7.5 0 1 0 .5 4M19.5 4.5V9H15")
    val Search = icon("search", "M10.5 4a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0 -13M15.5 15.5l5 5")
    val Plus = icon("plus", "M12 5v14M5 12h14", 2.2f)
    val Chats = icon("chats", "M4 5h16v11h-9l-4 4v-4H4zM8 9.2h8M8 12h5")
    val Contacts = icon("contacts", "M9 5a3.5 3.5 0 1 0 0 7a3.5 3.5 0 1 0 0 -7M3 20c0-3.5 2.5-5.5 6-5.5s6 2 6 5.5M16 5.5a3 3 0 0 1 0 6M18 14.8c2 .8 3 2.6 3 5.2")
    val Settings = icon("settings", "M4 7h9M17 7h3M15 5v4M4 12h3M11 12h9M9 10v4M4 17h8M16 17h4M14 15v4")
    val Attach = icon("attach", "M19 11l-7.5 7.5a4.5 4.5 0 0 1 -6.4 -6.4L12.6 4.6a3 3 0 0 1 4.3 4.3L9.6 16.2a1.5 1.5 0 0 1 -2.1 -2.1L14 7.6")
    val Mic = icon("mic", "M12 3.5a2.5 2.5 0 0 1 2.5 2.5v5a2.5 2.5 0 0 1 -5 0V6a2.5 2.5 0 0 1 2.5 -2.5zM6 11a6 6 0 0 0 12 0M12 17v3.5M9 20.5h6")
    val Send = icon("send", "M12 19V5M6 11l6 -6l6 6", 2.2f)
    val More = icon("more", "M12 5.5v.01M12 12v.01M12 18.5v.01", 3f)
    val Shield = icon("shield", "M12 3.5l7 2.5v5.5c0 4.5 -3 7.5 -7 9c-4 -1.5 -7 -4.5 -7 -9V6z")

    /** Bouclier coché : seulement pour un contact vérifié. */
    val ShieldVerified = icon("shield-verified", "M12 3.5l7 2.5v5.5c0 4.5 -3 7.5 -7 9c-4 -1.5 -7 -4.5 -7 -9V6zM9 12l2.2 2.2l4 -4.2")
    val Photo = icon("photo", "M4 5h16v14H4zM4 16l4.5 -4.5l4 4l2.5 -2.5l5 5M15.5 8.7v.01")
    val File = icon("file", "M6 3.5h8l4 4v13H6zM14 3.5v4h4")
    val Play = icon("play", "M8 5.5v13l10 -6.5z")
    val Stop = icon("stop", "M7 7h10v10H7z")
    val Check = icon("check", "M5 12.5l4.5 4.5L19 7.5", 2.2f)
    val Info = icon("info", CIRCLE + "M12 11.5v4.5M12 8v.01")
    val Warning = icon("warning", "M12 4l9 16H3zM12 10v4.5M12 17.2v.01")
    val Clock = icon("clock", CIRCLE + "M12 8v4.5l3 1.8")
    val Help = icon("help", CIRCLE + "M9.8 10a2.3 2.3 0 1 1 3.2 2.1c-.7 .3 -1 .8 -1 1.6M12 16.4v.01")
    val Network = icon("network", CIRCLE + "M4 12h16M12 4c3 2.5 3 13.5 0 16c-3 -2.5 -3 -13.5 0 -16")
    val Relay = icon("relay", "M4 5h16v6H4zM4 13h16v6H4zM7.5 8v.01M7.5 16v.01M11 8h5M11 16h5")
    val Phone = icon("phone", "M7.5 3h9v18h-9zM11 18h2")
    val Qr = icon("qr", "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2v2M20 14v6h-6v-2")
    val Scan = icon("scan", "M4 9V5h4M16 5h4v4M20 15v4h-4M8 19H4v-4M4 12h16")
    val Archive = icon("archive", "M4 5h16v4H4zM5.5 9v10h13V9M10 13h4")
    val Bell = icon("bell", "M6 17h12l-1.5 -2.5V10a4.5 4.5 0 0 0 -9 0v4.5zM10.5 20h3")
    val Save = icon("save", "M12 4v10M8 10.5l4 4l4 -4M5 19h14")
    val Battery = icon("battery", "M4 8h14v8H4zM20.5 11v2M7 11v2M10 11v2")
    val Next = icon("next", "M9 6l6 6l-6 6")
    val Once = icon("once", CIRCLE + "M10.5 9.5l2 -1.5v8")
    val Measure = icon("measure", "M4 19h16M7 16v-4M12 16V7M17 16v-6")
}
