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

    /// Keep the original text for storage and omit the former signature when displaying replies.
    private var replyText: String {
        guard message.text.unicodeScalars.contains("\u{1F6F0}") else { return message.text }
        var result = ""
        var afterBadge = false
        for character in message.text {
            if character.unicodeScalars.first == "\u{1F6F0}" {
                afterBadge = true
                continue
            }
            if afterBadge {
                afterBadge = false
                if character == " " && (result.isEmpty || result.last == " " || result.last == "\n") { continue }
                if result.last == " " && "\n.,!?".contains(character) { result.removeLast() }
            }
            result.append(character)
        }
        if afterBadge && result.last == " " { result.removeLast() }
        return result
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

    /// Only the mascot and the reply belong in the conversation.
    private var assistantReply: some View {
        let reply = replyText
        return HStack(alignment: .top, spacing: 10) {
            NexaMascot(size: 26, isThinking: message.isStreaming)
                .accessibilityLabel(agentName ?? message.role.title)

            Group {
                if message.isStreaming && reply.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    StreamingIndicator()
                        .frame(height: 22)
                } else {
                    Text(reply)
                        .font(.body)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(.top, 10)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
