import SwiftUI

// MARK: - Theme

enum MoltisTheme {
    static let error = Color(
        light: Color(red: 0xdc / 255, green: 0x26 / 255, blue: 0x26 / 255),
        dark: Color(red: 0xef / 255, green: 0x44 / 255, blue: 0x44 / 255)
    )
}

private extension Color {
    init(light: Color, dark: Color) {
        self.init(uiColor: UIColor { traits in
            traits.userInterfaceStyle == .dark ? UIColor(dark) : UIColor(light)
        })
    }
}

// MARK: - Message bubble

struct MessageBubble: View {
    let message: ChatMessage
    var agentName: String?

    private var isUser: Bool { message.role == .user }

    /// A quiet line under each reply: the model, the tokens it used and how
    /// long it took, like "deepseek-flash · 1,204 tokens · 3.2 s".
    private var metadataText: String? {
        guard message.role == .assistant, !message.isStreaming else { return nil }
        var parts: [String] = []
        if let model = message.model, !model.isEmpty {
            parts.append(model)
        }
        let tokens = (message.inputTokens ?? 0) + (message.outputTokens ?? 0)
        if message.inputTokens != nil || message.outputTokens != nil {
            let count = tokens.formatted(.number)
            parts.append(tokens == 1 ? "\(count) token" : "\(count) tokens")
        }
        if let ms = message.durationMs, ms > 0 {
            let seconds = Double(ms) / 1000
            parts.append(seconds.formatted(.number.precision(.fractionLength(1))) + " s")
        }
        return parts.isEmpty ? nil : parts.joined(separator: " \u{00B7} ")
    }

    var body: some View {
        switch message.role {
        case .system:
            systemBadge
        case .error:
            errorBadge
        case .user, .assistant:
            chatBubble
        }
    }

    // MARK: - System badge

    private var systemBadge: some View {
        Text(message.text)
            .font(.caption)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity, alignment: .center)
            .padding(.vertical, 4)
    }

    // MARK: - Error badge

    private var errorBadge: some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.caption)
                .foregroundStyle(MoltisTheme.error)
            Text(message.text)
                .font(.caption)
                .foregroundStyle(MoltisTheme.error)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 4)
        .background(MoltisTheme.error.opacity(0.08), in: Capsule())
        .frame(maxWidth: .infinity, alignment: .center)
        .padding(.vertical, 4)
    }

    // MARK: - Chat bubble

    @ViewBuilder
    private var chatBubble: some View {
        if isUser {
            userBubble
        } else {
            assistantReply
        }
    }

    /// The person's message: a soft rounded bubble on the right.
    private var userBubble: some View {
        HStack {
            Spacer(minLength: 56)
            Text(message.text)
                .font(.body)
                .textSelection(.enabled)
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(
                    Color(uiColor: .secondarySystemBackground),
                    in: RoundedRectangle(cornerRadius: 20, style: .continuous)
                )
        }
        .frame(maxWidth: .infinity, alignment: .trailing)
    }

    /// The agent's reply: no bubble, the mascot beside it and a quiet line
    /// of details under it.
    private var assistantReply: some View {
        HStack(alignment: .top, spacing: 10) {
            NexaMascot(size: 26, isThinking: message.isStreaming)
                .accessibilityLabel(agentName ?? message.role.title)

            VStack(alignment: .leading, spacing: 6) {
                if message.isStreaming && message.text.isEmpty {
                    StreamingIndicator()
                        .frame(height: 22)
                } else {
                    Text(message.text)
                        .font(.body)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                if let metadata = metadataText {
                    Text(metadata)
                        .font(.caption2)
                        .monospacedDigit()
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                }
            }
            .padding(.top, 10)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
