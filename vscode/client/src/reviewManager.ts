import * as vscode from 'vscode';

// ─────────────────────────────────────────────────────────────
// ReviewManager — 3-Stage Calm Review Request System
// for TaintFlow+
//
// Stage 1  →  30 seconds after first install
// Stage 2  →  5 minutes after next VS Code startup (if Stage 1 deferred)
// Stage 3  →  On any startup, 7+ days after first install (if Stage 2 deferred)
//
// Each stage has a progressively warmer message.
// Never interrupts scans. No telemetry. 100% offline.
// All state persisted locally via VS Code globalState.
// ─────────────────────────────────────────────────────────────

const REVIEW_STATE_KEY  = 'taintflow.reviewState';
const OPEN_VSX_URL      = 'https://open-vsx.org/extension/F1ZZ4N/taintflow-sast';

// Delay constants
const STAGE_1_DELAY_MS  = 30  * 1000;          // 30 seconds  — first install
const STAGE_2_DELAY_MS  = 5   * 60 * 1000;     // 5 minutes   — next startup
const STAGE_3_DAYS      = 7;                   // 7 days      — loyal user

// ── Stage messages ─────────────────────────────────────────────
const MESSAGES: Record<number, string> = {
    1: "👋 Welcome to TaintFlow+! We'd love to hear your first impressions — your review means a lot to us and helps other developers discover the extension.",
    2: '🔒 TaintFlow+ is working hard to keep your code secure. A quick review from you would mean the world to our small team.',
    3: "❤️ You've been using TaintFlow+ for a while now. Your honest feedback helps us grow and helps others find us. It only takes a moment.",
};

interface ReviewState {
    firstInstallDate: number;
    promptStage:      number;   // which stage to show next (1..3)
    reviewAsked:      boolean;  // user clicked Leave Review
    dontAskAgain:     boolean;  // user clicked Don't Ask Again
}

export class ReviewManager {
    private readonly context: vscode.ExtensionContext;
    private _timer: NodeJS.Timeout | null = null;

    constructor(context: vscode.ExtensionContext) {
        this.context = context;
    }

    // ── State helpers ──────────────────────────────────────────

    private getState(): ReviewState {
        return this.context.globalState.get<ReviewState>(REVIEW_STATE_KEY, {
            firstInstallDate: Date.now(),
            promptStage:      1,
            reviewAsked:      false,
            dontAskAgain:     false,
        });
    }

    private async setState(state: ReviewState): Promise<void> {
        await this.context.globalState.update(REVIEW_STATE_KEY, state);
    }

    // ── Public API ─────────────────────────────────────────────

    /**
     * Called once on extension activation.
     * Schedules the appropriate stage timer based on current state.
     */
    public scheduleStartupCheck(): void {
        const state = this.getState();

        // Ensure first install date is recorded
        if (!state.firstInstallDate) {
            state.firstInstallDate = Date.now();
            void this.setState(state);
        }

        // Guard: already responded
        if (state.reviewAsked || state.dontAskAgain) {
            return;
        }

        // Guard: user disabled the setting
        const config = vscode.workspace.getConfiguration('taintflow');
        if (!config.get<boolean>('enableReviewPrompt', true)) {
            return;
        }

        const daysSinceInstall =
            (Date.now() - state.firstInstallDate) / (1000 * 60 * 60 * 24);

        let delayMs: number;

        if (state.promptStage === 1) {
            // First ever activation — wait 30 seconds
            delayMs = STAGE_1_DELAY_MS;
        } else if (state.promptStage === 2) {
            // User deferred Stage 1 — wait 5 minutes this startup
            delayMs = STAGE_2_DELAY_MS;
        } else {
            // Stage 3 — only fire if 7+ days have passed
            if (daysSinceInstall < STAGE_3_DAYS) {
                return; // not yet eligible, skip this startup
            }
            delayMs = 0; // show promptly (after activation settles)
        }

        this._timer = setTimeout(async () => {
            await this._firePrompt();
        }, delayMs);
    }

    /**
     * Directly opens the Open VSX review page.
     * Available at any time via the Command Palette.
     */
    public async openReviewPage(): Promise<void> {
        await vscode.env.openExternal(vscode.Uri.parse(OPEN_VSX_URL));
    }

    /**
     * Clears the pending timer on extension deactivation.
     */
    public dispose(): void {
        if (this._timer !== null) {
            clearTimeout(this._timer);
            this._timer = null;
        }
    }

    // ── Internal ───────────────────────────────────────────────

    private async _firePrompt(): Promise<void> {
        const state = this.getState();

        // Re-check guards (settings may have changed while timer was pending)
        if (state.reviewAsked || state.dontAskAgain) {
            return;
        }
        const config = vscode.workspace.getConfiguration('taintflow');
        if (!config.get<boolean>('enableReviewPrompt', true)) {
            return;
        }

        const message = MESSAGES[state.promptStage] || MESSAGES[3];
        await this._showPrompt(message, state);
    }

    private async _showPrompt(message: string, state: ReviewState): Promise<void> {
        const LEAVE_REVIEW   = '⭐ Leave Review';
        const LATER          = 'Later';
        const DONT_ASK_AGAIN = "Don't Ask Again";

        const selection = await vscode.window.showInformationMessage(
            message,
            LEAVE_REVIEW,
            LATER,
            DONT_ASK_AGAIN
        );

        if (selection === LEAVE_REVIEW) {
            // Mark as reviewed — never show again
            state.reviewAsked = true;
            await this.setState(state);
            await this.openReviewPage();
        } else if (selection === DONT_ASK_AGAIN) {
            // Permanent opt-out
            state.dontAskAgain = true;
            await this.setState(state);
        } else {
            // "Later" or dismissed — advance to next stage for next startup
            if (state.promptStage < 3) {
                state.promptStage += 1;
            }
            // Stage 3 stays at 3 — repeats each startup until 7 days pass
            await this.setState(state);
        }
    }
}
