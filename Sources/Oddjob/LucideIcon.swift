import Foundation
import SwiftUI

enum LucideGlyphKind: CaseIterable, Sendable {
    case activity
    case appWindowMac
    case chevronDown
    case chevronRight
    case eye
    case folder
    case gitBranch
    case history
    case power
    case search
    case triangleAlert
    case x

    // Verbatim upstream Lucide (v1.66.0 / v1.96.0) official 24x24 geometry.
    var shapes: [LucideShape] {
        switch self {
        case .activity: // lucide: activity
            return [.path("M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2")]
        case .appWindowMac: // lucide: app-window-mac
            return [
                .rect(x: 2, y: 4, width: 20, height: 16, rx: 2),
                .path("M6 8h.01"),
                .path("M10 8h.01"),
                .path("M14 8h.01"),
            ]
        case .chevronDown: // lucide: chevron-down
            return [.path("m6 9 6 6 6-6")]
        case .chevronRight: // lucide: chevron-right
            return [.path("m9 18 6-6-6-6")]
        case .eye: // lucide: eye
            return [
                .path("M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"),
                .circle(cx: 12, cy: 12, r: 3),
            ]
        case .folder: // lucide: folder
            return [.path("M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z")]
        case .gitBranch: // lucide: git-branch
            return [
                .path("M15 6a9 9 0 0 0-9 9V3"),
                .circle(cx: 18, cy: 6, r: 3),
                .circle(cx: 6, cy: 18, r: 3),
            ]
        case .history: // lucide: history
            return [
                .path("M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"),
                .path("M3 3v5h5"),
                .path("M12 7v5l4 2"),
            ]
        case .power: // lucide: power
            return [
                .path("M12 2v10"),
                .path("M18.4 6.6a9 9 0 1 1-12.77.04"),
            ]
        case .search: // lucide: search
            return [
                .circle(cx: 11, cy: 11, r: 8),
                .path("m21 21-4.34-4.34"),
            ]
        case .triangleAlert: // lucide: triangle-alert
            return [
                .path("m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"),
                .path("M12 9v4"),
                .path("M12 17h.01"),
            ]
        case .x: // lucide: x
            return [
                .path("M18 6 6 18"),
                .path("m6 6 12 12"),
            ]
        }
    }

    var localPath24: Path? {
        var path = Path()
        for shape in shapes {
            let ok = shape.append(to: &path, map: { CGPoint(x: $0, y: $1) }, scale: 1)
            if !ok { return nil }
        }
        return path
    }
}

enum LucideShape: Sendable {
    case path(String)
    case circle(cx: CGFloat, cy: CGFloat, r: CGFloat)
    case rect(x: CGFloat, y: CGFloat, width: CGFloat, height: CGFloat, rx: CGFloat)
    case line(x1: CGFloat, y1: CGFloat, x2: CGFloat, y2: CGFloat)

    func append(to path: inout Path, map: (CGFloat, CGFloat) -> CGPoint, scale s: CGFloat) -> Bool {
        switch self {
        case .path(let d):
            return SVGPathParser.parse(d, into: &path, map: map)
        case .circle(let cx, let cy, let r):
            let center = map(cx, cy)
            let rad = r * s
            path.addEllipse(in: CGRect(x: center.x - rad, y: center.y - rad, width: rad * 2, height: rad * 2))
            return true
        case .rect(let x, let y, let w, let h, let rx):
            let origin = map(x, y)
            let rect = CGRect(x: origin.x, y: origin.y, width: w * s, height: h * s)
            path.addRoundedRect(in: rect, cornerSize: CGSize(width: rx * s, height: rx * s))
            return true
        case .line(let x1, let y1, let x2, let y2):
            path.move(to: map(x1, y1))
            path.addLine(to: map(x2, y2))
            return true
        }
    }
}

struct SVGPathParser {
    private static let regex = try? NSRegularExpression(
        pattern: #"[MmLlHhVvCcSsQqTtAaZz]|[-+]?(?:\d*\.\d+|\d+\.?)(?:[eE][-+]?\d+)?"#
    )

    private let tokens: [String]
    private var index = 0
    private var current = CGPoint.zero
    private var subpathStart = CGPoint.zero
    private var lastCubicControl: CGPoint?
    private var lastQuadControl: CGPoint?

    static func parse(_ d: String, into path: inout Path, map: (CGFloat, CGFloat) -> CGPoint) -> Bool {
        guard let regex else { return false }
        let nsRange = NSRange(d.startIndex..<d.endIndex, in: d)
        let tokens = regex.matches(in: d, range: nsRange).compactMap { Range($0.range, in: d).map { String(d[$0]) } }
        guard !tokens.isEmpty else { return false }
        var parser = SVGPathParser(tokens: tokens)
        return parser.run(into: &path, map: map)
    }

    private mutating func run(into path: inout Path, map: (CGFloat, CGFloat) -> CGPoint) -> Bool {
        var command: Character?
        while index < tokens.count {
            if let c = tokens[index].first, tokens[index].count == 1, c.isLetter {
                command = c
                index += 1
            } else if command == "M" {
                command = "L"
            } else if command == "m" {
                command = "l"
            }
            guard let cmd = command else { return false }
            let upper = cmd.uppercased().first!
            let isRel = cmd.isLowercase
            let isCubic = (upper == "C" || upper == "S")
            let isQuad = (upper == "Q" || upper == "T")

            switch upper {
            case "M":
                guard let x = number(), let y = number() else { return false }
                let nx = isRel ? current.x + x : x
                let ny = isRel ? current.y + y : y
                path.move(to: map(nx, ny))
                current = CGPoint(x: nx, y: ny)
                subpathStart = current
                lastCubicControl = nil
                lastQuadControl = nil
                command = isRel ? "l" : "L"
            case "L":
                guard let x = number(), let y = number() else { return false }
                let nx = isRel ? current.x + x : x
                let ny = isRel ? current.y + y : y
                path.addLine(to: map(nx, ny))
                current = CGPoint(x: nx, y: ny)
            case "H":
                guard let x = number() else { return false }
                let nx = isRel ? current.x + x : x
                path.addLine(to: map(nx, current.y))
                current.x = nx
            case "V":
                guard let y = number() else { return false }
                let ny = isRel ? current.y + y : y
                path.addLine(to: map(current.x, ny))
                current.y = ny
            case "C":
                guard let x1 = number(), let y1 = number(), let x2 = number(), let y2 = number(),
                      let x = number(), let y = number() else { return false }
                let ox = isRel ? current.x : 0, oy = isRel ? current.y : 0
                path.addCurve(
                    to: map(x + ox, y + oy),
                    control1: map(x1 + ox, y1 + oy),
                    control2: map(x2 + ox, y2 + oy)
                )
                current = CGPoint(x: x + ox, y: y + oy)
                lastCubicControl = CGPoint(x: x2 + ox, y: y2 + oy)
            case "S":
                guard let x2 = number(), let y2 = number(), let x = number(), let y = number() else { return false }
                let ox = isRel ? current.x : 0, oy = isRel ? current.y : 0
                let c1 = lastCubicControl ?? current
                let nx1 = 2 * current.x - c1.x, ny1 = 2 * current.y - c1.y
                path.addCurve(
                    to: map(x + ox, y + oy),
                    control1: map(nx1, ny1),
                    control2: map(x2 + ox, y2 + oy)
                )
                current = CGPoint(x: x + ox, y: y + oy)
                lastCubicControl = CGPoint(x: x2 + ox, y: y2 + oy)
            case "Q":
                guard let x1 = number(), let y1 = number(), let x = number(), let y = number() else { return false }
                let ox = isRel ? current.x : 0, oy = isRel ? current.y : 0
                path.addQuadCurve(to: map(x + ox, y + oy), control: map(x1 + ox, y1 + oy))
                current = CGPoint(x: x + ox, y: y + oy)
                lastQuadControl = CGPoint(x: x1 + ox, y: y1 + oy)
            case "T":
                guard let x = number(), let y = number() else { return false }
                let ox = isRel ? current.x : 0, oy = isRel ? current.y : 0
                let q1 = lastQuadControl.map { CGPoint(x: 2 * current.x - $0.x, y: 2 * current.y - $0.y) } ?? current
                path.addQuadCurve(to: map(x + ox, y + oy), control: map(q1.x, q1.y))
                current = CGPoint(x: x + ox, y: y + oy)
                lastQuadControl = q1
            case "A":
                guard let rx0 = number(), let ry0 = number(), let phi = number(),
                      let largeArc = number(), let sweep = number(), let x = number(), let y = number() else { return false }
                let nx = isRel ? current.x + x : x
                let ny = isRel ? current.y + y : y
                appendArc(
                    into: &path, map: map, x1: current.x, y1: current.y,
                    rx0: abs(rx0), ry0: abs(ry0), phiDeg: phi,
                    largeArc: largeArc != 0, sweep: sweep != 0, x2: nx, y2: ny
                )
                current = CGPoint(x: nx, y: ny)
            case "Z":
                path.closeSubpath()
                current = subpathStart
            default:
                return false
            }

            if !isCubic { lastCubicControl = nil }
            if !isQuad { lastQuadControl = nil }
        }
        return true
    }

    private mutating func number() -> CGFloat? {
        guard index < tokens.count, let value = Double(tokens[index]) else { return nil }
        index += 1
        return CGFloat(value)
    }

    private func appendArc(
        into path: inout Path, map: (CGFloat, CGFloat) -> CGPoint,
        x1: CGFloat, y1: CGFloat, rx0: CGFloat, ry0: CGFloat, phiDeg: CGFloat,
        largeArc: Bool, sweep: Bool, x2: CGFloat, y2: CGFloat
    ) {
        if x1 == x2 && y1 == y2 { return }
        guard rx0 > 0, ry0 > 0 else {
            path.addLine(to: map(x2, y2))
            return
        }
        let phi = phiDeg * .pi / 180
        let cosPhi = cos(phi), sinPhi = sin(phi)
        let dx = (x1 - x2) / 2, dy = (y1 - y2) / 2
        let x1p = cosPhi * dx + sinPhi * dy
        let y1p = -sinPhi * dx + cosPhi * dy

        var rx = rx0, ry = ry0
        let lambda = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry)
        if lambda > 1 {
            let s = sqrt(lambda)
            rx *= s
            ry *= s
        }

        let num = rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p
        let den = rx * rx * y1p * y1p + ry * ry * x1p * x1p
        let sign: CGFloat = (largeArc == sweep) ? -1 : 1
        let coef = den > 0 ? sign * sqrt(max(0, num / den)) : 0
        let cxp = coef * (rx * y1p / ry)
        let cyp = -coef * (ry * x1p / rx)
        let cx = cosPhi * cxp - sinPhi * cyp + (x1 + x2) / 2
        let cy = sinPhi * cxp + cosPhi * cyp + (y1 + y2) / 2

        func angle(_ ux: CGFloat, _ uy: CGFloat, _ vx: CGFloat, _ vy: CGFloat) -> CGFloat {
            atan2(ux * vy - uy * vx, ux * vx + uy * vy)
        }
        let theta1 = angle(1, 0, (x1p - cxp) / rx, (y1p - cyp) / ry)
        var delta = angle((x1p - cxp) / rx, (y1p - cyp) / ry, (-x1p - cxp) / rx, (-y1p - cyp) / ry)
        if !sweep && delta > 0 { delta -= 2 * .pi }
        else if sweep && delta < 0 { delta += 2 * .pi }

        let segments = max(1, Int(ceil(abs(delta) / (.pi / 2))))
        let dt = delta / CGFloat(segments)
        let alpha = 4.0 / 3.0 * tan(dt / 4)

        func ellipsePoint(_ t: CGFloat) -> (point: CGPoint, deriv: CGPoint) {
            let ct = cos(t), st = sin(t)
            let ex = rx * ct, ey = ry * st
            let px = cx + cosPhi * ex - sinPhi * ey
            let py = cy + sinPhi * ex + cosPhi * ey
            let dxT = -rx * st, dyT = ry * ct
            let tx = cosPhi * dxT - sinPhi * dyT
            let ty = sinPhi * dxT + cosPhi * dyT
            return (CGPoint(x: px, y: py), CGPoint(x: tx, y: ty))
        }

        for i in 0..<segments {
            let t0 = theta1 + CGFloat(i) * dt
            let t1 = t0 + dt
            let e0 = ellipsePoint(t0)
            let e1 = ellipsePoint(t1)
            let c1 = CGPoint(x: e0.point.x + alpha * e0.deriv.x, y: e0.point.y + alpha * e0.deriv.y)
            let c2 = CGPoint(x: e1.point.x - alpha * e1.deriv.x, y: e1.point.y - alpha * e1.deriv.y)
            let end = i == segments - 1 ? CGPoint(x: x2, y: y2) : e1.point
            path.addCurve(to: map(end.x, end.y), control1: map(c1.x, c1.y), control2: map(c2.x, c2.y))
        }
    }
}

struct LucideIcon: View {
    let kind: LucideGlyphKind
    var size: CGFloat = 14
    /// Stroke weight in Lucide's native 24×24 viewBox space (scaled proportionally by `size / 24`).
    var lineWidth: CGFloat = 1.75

    var body: some View {
        Canvas { ctx, canvasSize in
            let w = canvasSize.width
            let h = canvasSize.height
            let s = min(w, h) / 24.0
            let ox = (w - 24 * s) * 0.5
            let oy = (h - 24 * s) * 0.5
            var path = Path()
            for shape in kind.shapes {
                _ = shape.append(to: &path, map: { CGPoint(x: ox + $0 * s, y: oy + $1 * s) }, scale: s)
            }
            let actualStroke = max(0.95, lineWidth * s)
            let style = StrokeStyle(lineWidth: actualStroke, lineCap: .round, lineJoin: .round)
            ctx.stroke(path, with: .foreground, style: style)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}
