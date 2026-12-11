//! Detector for tool-call sequences that succeed without a final text answer.
//!
//! Complements `tool_loop_detector` (which targets *failure* loops) by
//! addressing the dual failure mode observed in third-party agents: the model
//! emits a chain of successful tool calls and stops without ever writing a
//! user-facing assistant message. The chat UI then surfaces only the raw tool
//! output blocks, leaving the user without an answer.
//!
//! Two escalation stages mirror `tool_loop_detector`:
//! 1. **Nudge** — inject a directive system message telling the model that it
//!    has gathered enough information and must now answer the user in plain
//!    text on the next turn.
//! 2. **Tool stripping** — on the very next iteration, pass an empty tool
//!    schema list to the LLM so it *physically* cannot emit another tool call
//!    and must respond as text.
//!
//! A turn that produces a substantive assistant text response resets both the
//! counter and the escalation stage. The substantive-text threshold matches
//! the one used by the runner's auto-continue logic so the two systems stay
//! aligned.

use std::collections::VecDeque;

/// Fingerprint of a single agent turn, used by the silent-success detector.
///
/// Unlike `tool_loop_detector::ToolCallFingerprint`, this records the *shape*
/// of a turn (did tools fire? was text emitted?) rather than per-call
/// failure details. One fingerprint per agent iteration, regardless of how
/// many parallel tool calls fired inside that iteration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnFingerprint {
    /// At least one tool call in this turn returned a successful result.
    pub had_successful_tool_call: bool,
    /// The assistant text emitted in this turn was substantive (>= the
    /// configured threshold after trimming).
    pub had_substantive_text: bool,
}

impl TurnFingerprint {
    /// Construct a fingerprint from a turn's outcome.
    #[must_use]
    pub fn new(had_successful_tool_call: bool, had_substantive_text: bool) -> Self {
        Self {
            had_successful_tool_call,
            had_substantive_text,
        }
    }

    /// Helper for the common "silent tool turn" case (tool ran, no text).
    #[must_use]
    pub fn silent_tool_turn() -> Self {
        Self {
            had_successful_tool_call: true,
            had_substantive_text: false,
        }
    }

    /// Helper for the common "final answer" case (text emitted, no tools or
    /// tools done).
    #[must_use]
    pub fn final_answer() -> Self {
        Self {
            had_successful_tool_call: false,
            had_substantive_text: true,
        }
    }
}

/// Escalation stages for the silent-success detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InterventionStage {
    /// No intervention active.
    #[default]
    None,
    /// Stage 1: a directive nudge has been queued; the next iteration still
    /// passes the normal tool schemas.
    Nudged,
    /// Stage 2: the next iteration will pass an empty tool list, forcing a
    /// text response. After that one forced-text turn the state returns to
    /// [`InterventionStage::None`].
    StripTools,
}

/// Result of recording a new turn fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SilentSuccessAction {
    /// No intervention — continue normally.
    None,
    /// Stage 1: inject a directive intervention message for the next LLM call.
    InjectNudge,
    /// Stage 2: strip tool schemas on the next LLM call.
    StripTools,
}

/// Detector for prolonged silent-success runs.
///
/// Tracks a ring buffer of recent turn fingerprints. When the last `window`
/// turns are all "successful tool call but no substantive text" the detector
/// fires an escalating intervention. A single substantive-text turn resets
/// state.
#[derive(Debug)]
pub struct SilentSuccessDetector {
    recent: VecDeque<TurnFingerprint>,
    window: usize,
    strip_on_second_fire: bool,
    stage: InterventionStage,
    /// Whether the stage-1 nudge has already been surfaced to the runner for
    /// the current intervention cycle. Cleared on a hard reset.
    nudge_delivered: bool,
}

impl SilentSuccessDetector {
    /// Create a new detector. `window == 0` disables detection entirely.
    ///
    /// Recommended defaults: `window = 5`, `strip_on_second_fire = true`.
    /// The window is larger than the failure detector because a few silent
    /// tool turns (search → read → read) are a legitimate research pattern;
    /// only after 5 consecutive silent turns does the absence of a final
    /// answer become suspicious.
    #[must_use]
    pub fn new(window: usize, strip_on_second_fire: bool) -> Self {
        Self {
            recent: VecDeque::with_capacity(window.max(1)),
            window,
            strip_on_second_fire,
            stage: InterventionStage::None,
            nudge_delivered: false,
        }
    }

    #[must_use]
    pub fn stage(&self) -> InterventionStage {
        self.stage
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.window > 0
    }

    /// Reset state after a substantive-text turn.
    pub fn reset(&mut self) {
        self.recent.clear();
        self.stage = InterventionStage::None;
        self.nudge_delivered = false;
    }

    /// Record a turn outcome and compute the next action.
    ///
    /// Returns:
    /// - `None` when no intervention should fire.
    /// - `InjectNudge` on the first fire (stage 1).
    /// - `StripTools` on the second consecutive fire, if enabled.
    pub fn record(&mut self, fp: TurnFingerprint) -> SilentSuccessAction {
        if self.window == 0 {
            return SilentSuccessAction::None;
        }

        // A substantive-text turn resets everything regardless of tool activity.
        // The user got an answer; whatever the model was doing landed safely.
        if fp.had_substantive_text {
            self.reset();
            return SilentSuccessAction::None;
        }

        // A turn that neither produced text nor a successful tool call is
        // uninteresting for this detector (it would be picked up by the
        // failure detector, auto-continue, or iteration cap instead). Track
        // it as a non-matching entry so it does not contaminate the window.
        if !fp.had_successful_tool_call {
            self.recent.push_back(fp);
            while self.recent.len() > self.window {
                self.recent.pop_front();
            }
            return SilentSuccessAction::None;
        }

        self.recent.push_back(fp);
        while self.recent.len() > self.window {
            self.recent.pop_front();
        }

        if self.recent.len() < self.window {
            return SilentSuccessAction::None;
        }

        if !self.all_silent_successes() {
            return SilentSuccessAction::None;
        }

        match self.stage {
            InterventionStage::None => {
                self.stage = InterventionStage::Nudged;
                SilentSuccessAction::InjectNudge
            },
            InterventionStage::Nudged if self.strip_on_second_fire => {
                self.stage = InterventionStage::StripTools;
                SilentSuccessAction::StripTools
            },
            InterventionStage::Nudged | InterventionStage::StripTools => {
                SilentSuccessAction::None
            },
        }
    }

    /// Called by the runner once the post-strip iteration has run. Fully
    /// resets the detector so the next window starts fresh.
    ///
    /// Same rationale as `tool_loop_detector::clear_strip_tools`: clearing
    /// only the stage but not the ring buffer would leave the deque full of
    /// matching silent turns, and a single new silent turn after tools are
    /// restored would immediately re-fire stage 2. Treat the forced text
    /// turn as a hard reset.
    pub fn clear_strip_tools(&mut self) {
        if self.stage == InterventionStage::StripTools {
            self.stage = InterventionStage::None;
            self.recent.clear();
            self.nudge_delivered = false;
        }
    }

    /// Compute the authoritative action at the end of a batch and advance
    /// internal bookkeeping so the same action is not returned twice.
    ///
    /// Mirrors `ToolLoopDetector::consume_pending_action` and inherits the
    /// same two edge-case guards:
    ///
    /// 1. **Trailing substantive-text turn in the same batch.** A batch like
    ///    `[silent, silent, silent_that_fires, substantive_text]` must not
    ///    apply the queued nudge — the user already got an answer.
    ///
    /// 2. **Stage-skip within one batch.** If both escalations fire within a
    ///    single batch, demote the stage back to `Nudged` and return
    ///    `InjectNudge` so the nudge lands first. Strip-tools fires next
    ///    batch if the pattern persists.
    pub fn consume_pending_action(&mut self) -> SilentSuccessAction {
        match self.stage {
            InterventionStage::None => SilentSuccessAction::None,
            InterventionStage::Nudged => {
                if self.nudge_delivered {
                    SilentSuccessAction::None
                } else {
                    self.nudge_delivered = true;
                    SilentSuccessAction::InjectNudge
                }
            },
            InterventionStage::StripTools => {
                if self.nudge_delivered {
                    SilentSuccessAction::StripTools
                } else {
                    self.stage = InterventionStage::Nudged;
                    self.nudge_delivered = true;
                    SilentSuccessAction::InjectNudge
                }
            },
        }
    }

    /// Snapshot of the current window for diagnostics.
    #[must_use]
    pub fn window_snapshot(&self) -> Vec<TurnFingerprint> {
        self.recent.iter().copied().collect()
    }

    fn all_silent_successes(&self) -> bool {
        self.recent.len() == self.window
            && self.recent.iter().all(|fp| {
                fp.had_successful_tool_call && !fp.had_substantive_text
            })
    }
}

/// Build the stage-1 nudge intervention message.
///
/// Deliberately phrased to **not** invite the model to overwrite work it has
/// already done — it asks for synthesis of the tool outputs that just ran,
/// not a new investigation. Mirrors the `AUTO_CONTINUE_NUDGE` philosophy in
/// `runner/mod.rs`.
#[must_use]
pub fn format_intervention_message(silent_turns: usize) -> String {
    let mut msg = String::from(
        "SYSTEM INTERVENTION — SILENT SUCCESS LOOP DETECTED\n\nYour last ",
    );
    msg.push_str(&silent_turns.to_string());
    msg.push_str(
        " turns each executed tools successfully but produced no user-facing text.\n\
         The user is waiting for an answer.\n\n\
         On your next turn:\n\
         1. Do NOT call any more tools.\n\
         2. Synthesize what the previous tool calls returned.\n\
         3. Respond to the user in plain text with the answer or summary.\n\
         4. If the tool results were not enough to answer, ask the user for clarification \
         in plain text rather than calling another tool.",
    );
    msg
}

/// Stage-2 reinforcement message used when the runner strips tool schemas
/// for the next iteration.
#[must_use]
pub fn format_strip_tools_message() -> String {
    "SYSTEM INTERVENTION — TOOLS DISABLED FOR THIS TURN\n\n\
     You have run several tool calls without producing a final answer for the user. \
     Tools are disabled for this single turn. Synthesize what you have already gathered \
     and respond to the user in plain text. If you cannot answer with the information \
     you have, say so and ask for clarification."
        .to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn silent() -> TurnFingerprint {
        TurnFingerprint::silent_tool_turn()
    }

    fn text() -> TurnFingerprint {
        TurnFingerprint::final_answer()
    }

    fn idle() -> TurnFingerprint {
        TurnFingerprint::new(false, false)
    }

    #[test]
    fn window_zero_disables_detection() {
        let mut d = SilentSuccessDetector::new(0, true);
        for _ in 0..10 {
            assert_eq!(d.record(silent()), SilentSuccessAction::None);
        }
        assert!(!d.is_enabled());
    }

    #[test]
    fn five_silent_turns_fire_nudge() {
        let mut d = SilentSuccessDetector::new(5, true);
        for _ in 0..4 {
            assert_eq!(d.record(silent()), SilentSuccessAction::None);
        }
        assert_eq!(d.record(silent()), SilentSuccessAction::InjectNudge);
        assert_eq!(d.stage(), InterventionStage::Nudged);
    }

    #[test]
    fn sixth_silent_turn_after_nudge_strips_tools() {
        let mut d = SilentSuccessDetector::new(5, true);
        for _ in 0..5 {
            let _ = d.record(silent());
        }
        assert_eq!(d.stage(), InterventionStage::Nudged);
        assert_eq!(d.record(silent()), SilentSuccessAction::StripTools);
        assert_eq!(d.stage(), InterventionStage::StripTools);
    }

    #[test]
    fn strip_disabled_stays_in_nudged() {
        let mut d = SilentSuccessDetector::new(5, false);
        for _ in 0..6 {
            let _ = d.record(silent());
        }
        assert_eq!(d.stage(), InterventionStage::Nudged);
    }

    #[test]
    fn substantive_text_resets_state() {
        let mut d = SilentSuccessDetector::new(5, true);
        for _ in 0..4 {
            let _ = d.record(silent());
        }
        // A real answer lands before the window fills — reset.
        let _ = d.record(text());
        assert_eq!(d.stage(), InterventionStage::None);
        assert!(d.window_snapshot().is_empty());

        // Need 5 more silent turns to fire.
        for i in 0..4 {
            assert_eq!(
                d.record(silent()),
                SilentSuccessAction::None,
                "iter {i} should not fire yet",
            );
        }
        assert_eq!(d.record(silent()), SilentSuccessAction::InjectNudge);
    }

    #[test]
    fn idle_turns_do_not_count_toward_silent_run() {
        // A turn with neither text nor tool call (e.g. malformed output) must
        // not be counted as a silent-success turn. It sits in the window but
        // breaks the all-match condition.
        let mut d = SilentSuccessDetector::new(5, true);
        let _ = d.record(silent());
        let _ = d.record(silent());
        let _ = d.record(idle()); // breaks the run
        let _ = d.record(silent());
        let _ = d.record(silent());
        // Window is full with [silent, silent, idle, silent, silent].
        // The idle turn means not all entries are silent-successes.
        assert_eq!(d.record(silent()), SilentSuccessAction::None);
        assert_eq!(d.stage(), InterventionStage::None);
    }

    #[test]
    fn short_research_pattern_does_not_fire() {
        // Three silent tool turns (search → read → read), then a final
        // text answer. This is a legitimate research pattern and must not
        // trigger any intervention.
        let mut d = SilentSuccessDetector::new(5, true);
        let _ = d.record(silent());
        let _ = d.record(silent());
        let _ = d.record(silent());
        let _ = d.record(text());
        assert_eq!(d.stage(), InterventionStage::None);
    }

    #[test]
    fn clear_strip_tools_resets_state_fully() {
        let mut d = SilentSuccessDetector::new(5, true);
        for _ in 0..5 {
            let _ = d.record(silent());
        }
        let _ = d.record(silent());
        assert_eq!(d.stage(), InterventionStage::StripTools);
        d.clear_strip_tools();
        assert_eq!(d.stage(), InterventionStage::None);
        assert!(d.window_snapshot().is_empty());
    }

    #[test]
    fn post_strip_single_silent_does_not_immediately_refire() {
        // Regression mirror of tool_loop_detector::post_strip_single_failure_does_not_immediately_refire.
        // After stage 2 has fired and the runner calls clear_strip_tools(),
        // a single silent turn must NOT jump straight back to StripTools.
        let mut d = SilentSuccessDetector::new(5, true);
        for _ in 0..5 {
            let _ = d.record(silent());
        }
        assert_eq!(d.stage(), InterventionStage::Nudged);
        let _ = d.record(silent());
        assert_eq!(d.stage(), InterventionStage::StripTools);

        d.clear_strip_tools();

        // One fresh silent turn must not re-escalate.
        assert_eq!(d.record(silent()), SilentSuccessAction::None);
        assert_eq!(d.stage(), InterventionStage::None);

        // Four more silent turns are needed before stage 1 fires again.
        for i in 0..3 {
            assert_eq!(
                d.record(silent()),
                SilentSuccessAction::None,
                "iter {i} should not fire yet",
            );
        }
        assert_eq!(d.record(silent()), SilentSuccessAction::InjectNudge);
        assert_eq!(d.stage(), InterventionStage::Nudged);
    }

    #[test]
    fn consume_pending_action_none_when_empty() {
        let mut d = SilentSuccessDetector::new(5, true);
        assert_eq!(d.consume_pending_action(), SilentSuccessAction::None);
    }

    #[test]
    fn consume_pending_action_returns_nudge_once_then_none() {
        let mut d = SilentSuccessDetector::new(5, true);
        for _ in 0..5 {
            let _ = d.record(silent());
        }
        assert_eq!(d.consume_pending_action(), SilentSuccessAction::InjectNudge);
        assert_eq!(d.consume_pending_action(), SilentSuccessAction::None);
    }

    #[test]
    fn consume_pending_action_strip_only_after_nudge_delivered() {
        let mut d = SilentSuccessDetector::new(5, true);
        for _ in 0..5 {
            let _ = d.record(silent());
        }
        assert_eq!(d.consume_pending_action(), SilentSuccessAction::InjectNudge);
        // Next batch: another silent turn advances stage to StripTools.
        let _ = d.record(silent());
        assert_eq!(d.stage(), InterventionStage::StripTools);
        assert_eq!(
            d.consume_pending_action(),
            SilentSuccessAction::StripTools,
        );
    }

    #[test]
    fn trailing_substantive_text_in_same_batch_suppresses_intervention() {
        // Mirror of tool_loop_detector::trailing_success_in_same_batch_suppresses_intervention.
        // [silent, silent, silent, silent, silent_that_fires, substantive_text]
        // must end with no intervention because the user got their answer.
        let mut d = SilentSuccessDetector::new(5, true);
        for _ in 0..4 {
            let _ = d.record(silent());
        }
        // Start of a batch:
        let action_on_fifth = d.record(silent());
        assert_eq!(action_on_fifth, SilentSuccessAction::InjectNudge);
        // ...but the model recovered in the same batch.
        let _ = d.record(text());
        assert_eq!(d.stage(), InterventionStage::None);
        // End-of-batch query — must return None.
        assert_eq!(d.consume_pending_action(), SilentSuccessAction::None);
    }

    #[test]
    fn stage_skip_in_one_batch_delivers_nudge_first() {
        // Mirror of tool_loop_detector::stage_skip_in_one_batch_delivers_nudge_first.
        // Six silent turns in one batch — calls 5 and 6 would fire nudge and
        // strip-tools respectively. Without the guard the runner would skip
        // the nudge. consume_pending_action must demote stage back to Nudged.
        let mut d = SilentSuccessDetector::new(5, true);
        for _ in 0..4 {
            let _ = d.record(silent());
        }
        let r5 = d.record(silent()); // → Nudged
        let r6 = d.record(silent()); // → StripTools
        assert_eq!(r5, SilentSuccessAction::InjectNudge);
        assert_eq!(r6, SilentSuccessAction::StripTools);
        assert_eq!(d.stage(), InterventionStage::StripTools);

        // End-of-batch: nudge must land first.
        assert_eq!(
            d.consume_pending_action(),
            SilentSuccessAction::InjectNudge,
        );
        assert_eq!(d.stage(), InterventionStage::Nudged);
        assert_eq!(d.consume_pending_action(), SilentSuccessAction::None);

        // Next batch with another silent turn → promotes to StripTools again.
        let _ = d.record(silent());
        assert_eq!(d.stage(), InterventionStage::StripTools);
        assert_eq!(
            d.consume_pending_action(),
            SilentSuccessAction::StripTools,
        );
    }

    #[test]
    fn intervention_message_contains_evidence() {
        let msg = format_intervention_message(5);
        assert!(msg.contains("SILENT SUCCESS LOOP DETECTED"));
        assert!(msg.contains("5 turns"));
        assert!(msg.contains("Do NOT"));
        assert!(msg.contains("plain text"));
        assert!(msg.contains("Synthesize"));
    }

    #[test]
    fn strip_tools_message_is_concise_and_actionable() {
        let msg = format_strip_tools_message();
        assert!(msg.contains("TOOLS DISABLED"));
        assert!(msg.contains("plain text"));
        assert!(msg.contains("Synthesize"));
    }

    #[test]
    fn fingerprint_helpers_are_correct() {
        let s = TurnFingerprint::silent_tool_turn();
        assert!(s.had_successful_tool_call);
        assert!(!s.had_substantive_text);

        let t = TurnFingerprint::final_answer();
        assert!(!t.had_successful_tool_call);
        assert!(t.had_substantive_text);

        let mixed = TurnFingerprint::new(true, true);
        assert!(mixed.had_successful_tool_call);
        assert!(mixed.had_substantive_text);
    }

    #[test]
    fn window_size_one_fires_on_first_silent_turn() {
        // Degenerate but supported configuration.
        let mut d = SilentSuccessDetector::new(1, true);
        assert_eq!(d.record(silent()), SilentSuccessAction::InjectNudge);
        assert_eq!(d.stage(), InterventionStage::Nudged);
    }
}
