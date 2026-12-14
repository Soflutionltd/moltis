import SwiftUI

/// Nexa's mascot, drawn with shapes like the Mac app: a teal head with an
/// antenna, blinking eyes and pink cheeks. While `isThinking`, the antenna
/// pulses and the eyes look up.
struct NexaMascot: View {
    var size: CGFloat = 28
    var isThinking = false

    private static let body = Color(red: 0x14 / 255, green: 0xb8 / 255, blue: 0xa6 / 255)
    private static let shade = Color(red: 0x0f / 255, green: 0x76 / 255, blue: 0x6e / 255)
    private static let glow = Color(red: 0x5e / 255, green: 0xea / 255, blue: 0xd4 / 255)
    private static let pupil = Color(red: 0x0b / 255, green: 0x1f / 255, blue: 0x1c / 255)
    private static let cheek = Color(red: 0xfd / 255, green: 0xa4 / 255, blue: 0xaf / 255)

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        TimelineView(.animation(paused: reduceMotion)) { context in
            let time = context.date.timeIntervalSinceReferenceDate
            mascot(blink: blinkAmount(at: time), glow: glowAmount(at: time))
        }
        .frame(width: size, height: size * 1.25)
        .accessibilityHidden(true)
    }

    private func mascot(blink: CGFloat, glow: Double) -> some View {
        let head = size
        let eyeWidth = head * 0.2
        let eyeHeight = head * 0.25
        let pupilSize = head * 0.11
        let lookUp = isThinking ? -(eyeHeight - pupilSize) * 0.3 : 0
        return VStack(spacing: 0) {
            Circle()
                .fill(Self.glow)
                .frame(width: head * 0.16, height: head * 0.16)
                .opacity(glow)
            Rectangle()
                .fill(Self.shade)
                .frame(width: max(head * 0.05, 1), height: head * 0.09)
            ZStack {
                RoundedRectangle(cornerRadius: head * 0.42, style: .continuous)
                    .fill(Self.shade)
                    .offset(y: head * 0.05)
                RoundedRectangle(cornerRadius: head * 0.42, style: .continuous)
                    .fill(Self.body)
                HStack(spacing: head * 0.1) {
                    ForEach(0..<2, id: \.self) { _ in
                        Capsule()
                            .fill(.white)
                            .frame(width: eyeWidth, height: eyeHeight)
                            .overlay {
                                Circle()
                                    .fill(Self.pupil)
                                    .frame(width: pupilSize, height: pupilSize)
                                    .offset(y: lookUp)
                            }
                            .clipShape(Capsule())
                            .scaleEffect(x: 1, y: blink, anchor: .center)
                    }
                }
                .offset(y: -head * 0.04)
                HStack(spacing: head * 0.52) {
                    ForEach(0..<2, id: \.self) { _ in
                        Capsule()
                            .fill(Self.cheek.opacity(0.7))
                            .frame(width: head * 0.11, height: head * 0.07)
                    }
                }
                .offset(y: head * 0.16)
            }
            .frame(width: head, height: head)
        }
    }

    /// Eyes stay open, with a quick blink every few seconds.
    private func blinkAmount(at time: TimeInterval) -> CGFloat {
        guard !reduceMotion else { return 1 }
        let cycle = time.truncatingRemainder(dividingBy: 4.2) / 4.2
        guard cycle > 0.94 else { return 1 }
        let closing = (cycle - 0.94) / 0.06
        return max(1 - sin(closing * .pi), 0.1)
    }

    /// The antenna glows softly, and pulses faster while thinking.
    private func glowAmount(at time: TimeInterval) -> Double {
        guard !reduceMotion else { return 1 }
        let period = isThinking ? 0.7 : 2.4
        let phase = time.truncatingRemainder(dividingBy: period) / period
        return 0.45 + 0.55 * (0.5 + 0.5 * sin(phase * 2 * .pi))
    }
}

#Preview {
    HStack(spacing: 24) {
        NexaMascot(size: 28)
        NexaMascot(size: 28, isThinking: true)
        NexaMascot(size: 64)
    }
    .padding()
}
