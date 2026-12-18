// SPDX-License-Identifier: AGPL-3.0-only
import Foundation

/// Durée lisible.
public func duration(_ secs: UInt64) -> String {
    switch secs {
    case let s where s > 0 && s % 604_800 == 0: return "\(s / 604_800) sem."
    case let s where s > 0 && s % 86_400 == 0: return "\(s / 86_400) j"
    case let s where s > 0 && s % 3_600 == 0: return "\(s / 3_600) h"
    case let s where s > 0 && s % 60 == 0: return "\(s / 60) min"
    default: return "\(secs) s"
    }
}

/// Règle F17 sur iOS : iOS ne publie pas de date de correctif ; l'application avertit quand la version
/// majeure du système est antérieure à la version courante connue à la publication de l'application.
public enum SecurityPatch {
    /// Version majeure d'iOS courante à la publication (à relever à chaque version de l'application).
    public static let currentMajor = 26

    public static func tooOld(osVersion: OperatingSystemVersion) -> Bool {
        osVersion.majorVersion < currentMajor
    }
}
