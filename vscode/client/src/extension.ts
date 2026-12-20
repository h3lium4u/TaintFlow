import * as vscode from 'vscode';
import * as cp from 'child_process';
import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import * as crypto from 'crypto';
import { ReviewManager } from './reviewManager';

// ─────────────────────────────────────────────────────────────
// Diagnostic collection, caching, and active state tracking
// ─────────────────────────────────────────────────────────────
let diagnosticCollection: vscode.DiagnosticCollection;
let statusBarItem: vscode.StatusBarItem;
const activeProcesses = new Map<string, cp.ChildProcess>();
const debounceTimers = new Map<string, NodeJS.Timeout>();

// Global findings list for the Explorer, Dashboard, and Reports
let currentFindings: TaintFlowFinding[] = [];
let problemsPanelOpenedThisSession = false;

// Performance timing stats
interface PerfMetrics {
    lastScanTimeMs: number;
    totalFilesScanned: number;
    cacheHits: number;
    cacheMisses: number;
}
let performanceMetrics: PerfMetrics = {
    lastScanTimeMs: 0,
    totalFilesScanned: 0,
    cacheHits: 0,
    cacheMisses: 0
};

// Cache format inside workspaceState
interface CacheEntry {
    hash: string;
    findings: TaintFlowFinding[];
}

// Severity colors
const SEVERITY_COLORS: Record<string, string> = {
    CRITICAL: '#8b0000', // Dark Red
    HIGH:     '#ff0000', // Red
    MEDIUM:   '#ffa500', // Orange
    LOW:      '#0000ff', // Blue
};

// Severity mapping from TaintFlow → VS Code
const SEVERITY_MAP: Record<string, vscode.DiagnosticSeverity> = {
    CRITICAL: vscode.DiagnosticSeverity.Error,
    HIGH:     vscode.DiagnosticSeverity.Error,
    MEDIUM:   vscode.DiagnosticSeverity.Warning,
    LOW:      vscode.DiagnosticSeverity.Information,
};

interface PathEntry {
    file_path:   string;
    line_number: number;
    message:     string;
}

interface TaintFlowFinding {
    cwe:            string;
    title:          string;
    description:    string;
    file_path:      string;
    line_number:    number;
    severity:       string;
    code_flow_path: PathEntry[];
    provenance?:    string;
    trust_level?:   string;
    witness?:       string[];
}

// Persistent Daemon state (opt-in via taintflow.intel.usePersistentDaemon)
let knowledgeGapsChannel: vscode.OutputChannel | undefined;

interface DaemonPendingReq {
    resolve: (value: any) => void;
    reject: (err: Error) => void;
}

class TaintFlowDaemonClient {
    private proc: cp.ChildProcess | undefined;
    private buffer = '';
    private nextId = 1;
    private pending = new Map<number, DaemonPendingReq>();
    private workspacePath = '';
    private intelMode = 'on';
    private mutationMode = 'receiver';

    constructor(private readonly binaryPath: string) {}

    public matches(workspacePath: string, intelMode: string, mutationMode: string): boolean {
        return (
            !!this.proc &&
            !this.proc.killed &&
            this.workspacePath === workspacePath &&
            this.intelMode === intelMode &&
            this.mutationMode === mutationMode
        );
    }

    public start(workspacePath: string, intelMode: string, mutationMode: string): void {
        this.dispose();
        this.workspacePath = workspacePath;
        this.intelMode = intelMode;
        this.mutationMode = mutationMode;

        this.proc = cp.spawn(
            this.binaryPath,
            [
                'daemon',
                '--workspace', workspacePath,
                '--intel', intelMode,
                '--mutation-mode', mutationMode,
            ],
            { stdio: ['pipe', 'pipe', 'pipe'] }
        );

        this.proc.stdout?.on('data', (chunk: Buffer) => {
            this.buffer += chunk.toString('utf8');
            let idx: number;
            while ((idx = this.buffer.indexOf('\n')) !== -1) {
                const line = this.buffer.slice(0, idx).trim();
                this.buffer = this.buffer.slice(idx + 1);
                if (!line) continue;
                try {
                    const msg = JSON.parse(line);
                    if (typeof msg.id === 'number' && this.pending.has(msg.id)) {
                        const req = this.pending.get(msg.id)!;
                        this.pending.delete(msg.id);
                        if (msg.error) {
                            req.reject(new Error(msg.error.message || 'Daemon RPC error'));
                        } else {
                            req.resolve(msg.result);
                        }
                    }
                } catch (e) {
                    console.error('TaintFlow Daemon parse error:', e);
                }
            }
        });

        this.proc.on('exit', () => {
            for (const req of this.pending.values()) {
                req.reject(new Error('TaintFlow daemon exited unexpectedly'));
            }
            this.pending.clear();
            this.proc = undefined;
            if (daemonClient === this) {
                daemonClient = undefined;
            }
        });
    }

    public request(method: string, params?: any): Promise<any> {
        if (!this.proc || !this.proc.stdin) {
            return Promise.reject(new Error('Daemon process is not running'));
        }
        const id = this.nextId++;
        const payload = JSON.stringify(params ? { id, method, params } : { id, method }) + '\n';
        return new Promise((resolve, reject) => {
            this.pending.set(id, { resolve, reject });
            this.proc!.stdin!.write(payload, err => {
                if (err && this.pending.has(id)) {
                    this.pending.delete(id);
                    reject(err);
                }
            });
        });
    }

    public dispose(): void {
        if (this.proc && !this.proc.killed) {
            try {
                if (this.proc.stdin?.writable) {
                    this.proc.stdin.write(JSON.stringify({ id: this.nextId++, method: 'shutdown' }) + '\n');
                }
                this.proc.kill();
            } catch (e) {}
        }
        this.proc = undefined;
        for (const req of this.pending.values()) {
            req.reject(new Error('Daemon disposed'));
        }
        this.pending.clear();
    }
}

let daemonClient: TaintFlowDaemonClient | undefined;

// Decoration Types
let criticalDecorationType: vscode.TextEditorDecorationType;
let highDecorationType: vscode.TextEditorDecorationType;
let mediumDecorationType: vscode.TextEditorDecorationType;
let lowDecorationType: vscode.TextEditorDecorationType;

// Explorer Tree Data Provider Reference
let explorerProvider: TaintFlowExplorerProvider;

// ─────────────────────────────────────────────────────────────
// Extension activation
// ─────────────────────────────────────────────────────────────
export function activate(context: vscode.ExtensionContext): void {
    diagnosticCollection = vscode.languages.createDiagnosticCollection('taintflow');
    context.subscriptions.push(diagnosticCollection);

    // Review manager — 3-stage calm review prompts, fully decoupled from scan activity
    const reviewManager = new ReviewManager(context);
    reviewManager.scheduleStartupCheck();
    context.subscriptions.push({ dispose: () => reviewManager.dispose() });

    // Initialize Status Bar Item
    statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    statusBarItem.text = '$(shield) TaintFlow SAST: Idle';
    statusBarItem.show();
    context.subscriptions.push(statusBarItem);

    // Initialize Decoration Types
    criticalDecorationType = vscode.window.createTextEditorDecorationType({
        isWholeLine: true,
        backgroundColor: 'rgba(139, 0, 0, 0.1)',
        border: '1px solid rgba(139, 0, 0, 0.4)',
        overviewRulerColor: 'darkred',
        overviewRulerLane: vscode.OverviewRulerLane.Right,
    });
    highDecorationType = vscode.window.createTextEditorDecorationType({
        isWholeLine: true,
        backgroundColor: 'rgba(255, 0, 0, 0.08)',
        border: '1px dotted rgba(255, 0, 0, 0.3)',
        overviewRulerColor: 'red',
        overviewRulerLane: vscode.OverviewRulerLane.Right,
    });
    mediumDecorationType = vscode.window.createTextEditorDecorationType({
        isWholeLine: true,
        backgroundColor: 'rgba(255, 165, 0, 0.06)',
        border: '1px dashed rgba(255, 165, 0, 0.25)',
        overviewRulerColor: 'orange',
        overviewRulerLane: vscode.OverviewRulerLane.Right,
    });
    lowDecorationType = vscode.window.createTextEditorDecorationType({
        isWholeLine: true,
        backgroundColor: 'rgba(0, 0, 255, 0.04)',
        border: '1px solid rgba(0, 0, 255, 0.15)',
        overviewRulerColor: 'blue',
        overviewRulerLane: vscode.OverviewRulerLane.Right,
    });

    context.subscriptions.push(criticalDecorationType, highDecorationType, mediumDecorationType, lowDecorationType);

    // Register Explorer Tree View
    explorerProvider = new TaintFlowExplorerProvider();
    vscode.window.registerTreeDataProvider('taintflowExplorer', explorerProvider);

    // Register CodeLens Provider (High and Critical only)
    context.subscriptions.push(
        vscode.languages.registerCodeLensProvider(
            { scheme: 'file', language: 'python' },
            new TaintFlowCodeLensProvider()
        ),
        vscode.languages.registerCodeLensProvider(
            { scheme: 'file', language: 'java' },
            new TaintFlowCodeLensProvider()
        )
    );

    // Register CodeAction / Quick Fix Provider
    context.subscriptions.push(
        vscode.languages.registerCodeActionsProvider(
            { scheme: 'file', language: 'python' },
            new TaintFlowCodeActionProvider(),
            { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
        ),
        vscode.languages.registerCodeActionsProvider(
            { scheme: 'file', language: 'java' },
            new TaintFlowCodeActionProvider(),
            { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
        )
    );

    // Register events for automatic live analysis
    context.subscriptions.push(
        vscode.workspace.onDidOpenTextDocument(doc => {
            if (isSupportedLanguage(doc) && isAutoScanEnabled()) {
                triggerDebouncedScan(doc, context);
            }
        })
    );

    context.subscriptions.push(
        vscode.workspace.onDidChangeTextDocument(event => {
            if (isSupportedLanguage(event.document) && isAutoScanEnabled()) {
                triggerDebouncedScan(event.document, context);
            }
        })
    );

    context.subscriptions.push(
        vscode.workspace.onDidSaveTextDocument(async doc => {
            if (
                isSupportedLanguage(doc) &&
                isPersistentDaemonEnabled()
            ) {
                await runDaemonDidSave(doc, context);
            }
        })
    );

    context.subscriptions.push(
        vscode.window.onDidChangeActiveTextEditor(editor => {
            if (editor && isSupportedLanguage(editor.document) && isAutoScanEnabled()) {
                triggerDebouncedScan(editor.document, context);
            }
        })
    );

    context.subscriptions.push(
        vscode.workspace.onDidCloseTextDocument(doc => {
            const uriStr = doc.uri.toString();
            // Clear timers
            if (debounceTimers.has(uriStr)) {
                clearTimeout(debounceTimers.get(uriStr)!);
                debounceTimers.delete(uriStr);
            }
            // Kill active process
            if (activeProcesses.has(uriStr)) {
                try { activeProcesses.get(uriStr)!.kill(); } catch (e) {}
                activeProcesses.delete(uriStr);
            }
            // Clear diagnostics
            diagnosticCollection.delete(doc.uri);
            // Remove from global findings
            currentFindings = currentFindings.filter(f => f.file_path !== doc.fileName);
            explorerProvider.refresh();
            updateStatusBar();
        })
    );

    // Commands registration
    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.scanFile', async () => {
            const editor = vscode.window.activeTextEditor;
            if (!editor) {
                vscode.window.showWarningMessage('TaintFlow SAST: No active file to scan.');
                return;
            }
            await runScanForDocument(editor.document, context);
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.scanWorkspace', async () => {
            const folders = vscode.workspace.workspaceFolders;
            if (!folders || folders.length === 0) {
                vscode.window.showWarningMessage('TaintFlow SAST: No workspace folder open.');
                return;
            }
            for (const folder of folders) {
                await scanWorkspacePath(folder.uri.fsPath, context);
            }
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.openReport', () => {
            vscode.commands.executeCommand('workbench.action.problems.focus');
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.jumpToLine', async (filePath: string, line: number) => {
            if (!fs.existsSync(filePath)) return;
            const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(filePath));
            const editor = await vscode.window.showTextDocument(doc);
            const pos = new vscode.Position(Math.max(0, line - 1), 0);
            editor.selection = new vscode.Selection(pos, pos);
            editor.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.explainFinding', (findingJson: string) => {
            try {
                const finding = JSON.parse(findingJson) as TaintFlowFinding;
                openExplanationWebview(finding, context);
            } catch (e) {
                vscode.window.showErrorMessage('TaintFlow SAST: Failed to open explanation webview.');
            }
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.ignoreFinding', async (filePath: string, line: number) => {
            const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(filePath));
            const editor = await vscode.window.showTextDocument(doc);
            const lineText = doc.lineAt(Math.max(0, line - 1)).text;
            
            // Append ignore comment to target line
            const commentToken = doc.languageId === 'python' ? ' # taintflow-ignore' : ' // taintflow-ignore';
            if (!lineText.includes('taintflow-ignore')) {
                await editor.edit(editBuilder => {
                    const pos = new vscode.Position(Math.max(0, line - 1), lineText.length);
                    editBuilder.insert(pos, commentToken);
                });
                vscode.window.showInformationMessage(`TaintFlow SAST: Ignored finding on line ${line}`);
            }
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.exportSarif', async () => {
            await exportSarifReport();
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.openDashboard', () => {
            openDashboardWebview(context);
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.showKnowledgeGaps', async () => {
            await showKnowledgeGapsCommand(context);
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.draftModels', async () => {
            await draftModelsCommand(context);
        })
    );

    // Command: Rate extension — opens Open VSX review page at any time via Command Palette
    context.subscriptions.push(
        vscode.commands.registerCommand('taintflow.rateExtension', async () => {
            await reviewManager.openReviewPage();
        })
    );

    // Initial check
    const activeEditor = vscode.window.activeTextEditor;
    if (activeEditor && isSupportedLanguage(activeEditor.document) && isAutoScanEnabled()) {
        triggerDebouncedScan(activeEditor.document, context);
    }

    console.log('TaintFlow SAST Security Scanner activated.');
}

export function deactivate(): void {
    for (const timer of debounceTimers.values()) {
        clearTimeout(timer);
    }
    debounceTimers.clear();

    for (const proc of activeProcesses.values()) {
        try { proc.kill(); } catch (e) {}
    }
    activeProcesses.clear();

    daemonClient?.dispose();
    daemonClient = undefined;
    knowledgeGapsChannel?.dispose();

    diagnosticCollection?.clear();
}

// ─────────────────────────────────────────────────────────────
// Configuration helper getters
// ─────────────────────────────────────────────────────────────
function isAutoScanEnabled(): boolean {
    return vscode.workspace.getConfiguration('taintflow').get<boolean>('autoScan', true);
}

function getDebounceDelay(): number {
    return vscode.workspace.getConfiguration('taintflow').get<number>('debounceDelay', 600);
}

function getSeverityThreshold(): string {
    return vscode.workspace.getConfiguration('taintflow').get<string>('severityThreshold', 'LOW').toUpperCase();
}

function getIgnoredRules(): string[] {
    return vscode.workspace.getConfiguration('taintflow').get<string[]>('ignoredRules', []);
}

function getIgnoredFiles(): string[] {
    return vscode.workspace.getConfiguration('taintflow').get<string[]>('ignoredFiles', []);
}

function getCustomCliPath(): string {
    return vscode.workspace.getConfiguration('taintflow').get<string>('cliPath', '');
}

function getIntelMode(): string {
    const mode = vscode.workspace.getConfiguration('taintflow').get<string>('intel.mode', 'on').toLowerCase();
    return mode === 'shadow' ? 'shadow' : 'on';
}

function getIntelMutationMode(): string {
    const mm = vscode.workspace.getConfiguration('taintflow').get<string>('intel.mutationMode', 'aliased').toLowerCase();
    return mm === 'receiver' ? 'receiver' : 'aliased';
}

function isPersistentDaemonEnabled(): boolean {
    return vscode.workspace.getConfiguration('taintflow').get<boolean>('intel.usePersistentDaemon', true);
}

function getIntelCliArgsSuffix(): string {
    return ` --intel "${getIntelMode()}" --mutation-mode "${getIntelMutationMode()}"`;
}

function resolveBinaryPath(context: vscode.ExtensionContext): string {
    let binaryPath = getCustomCliPath();
    if (!binaryPath || !fs.existsSync(binaryPath)) {
        const extensionPath = context.extensionPath;
        let binaryName = '';
        if (process.platform === 'win32') {
            binaryName = 'taintflow-cli.exe';
        } else if (process.platform === 'darwin') {
            binaryName = 'taintflow-cli-macos';
        } else {
            binaryName = 'taintflow-cli-linux';
        }
        binaryPath = path.join(extensionPath, 'bin', binaryName);
    }
    return binaryPath;
}

async function ensureDaemonReady(
    workspacePath: string,
    context: vscode.ExtensionContext
): Promise<TaintFlowDaemonClient | undefined> {
    const mode = getIntelMode();
    if (!isPersistentDaemonEnabled()) {
        return undefined;
    }
    const binaryPath = resolveBinaryPath(context);
    if (!fs.existsSync(binaryPath)) {
        return undefined;
    }
    const mm = getIntelMutationMode();
    if (!daemonClient || !daemonClient.matches(workspacePath, mode, mm)) {
        daemonClient?.dispose();
        daemonClient = new TaintFlowDaemonClient(binaryPath);
        daemonClient.start(workspacePath, mode, mm);
        await daemonClient.request('scan_workspace');
    }
    return daemonClient;
}

function applyWorkspaceFindings(findings: TaintFlowFinding[]): void {
    const filtered = filterFindingsBySettings(findings);
    currentFindings = filtered;

    const byFile = new Map<string, TaintFlowFinding[]>();
    for (const f of filtered) {
        const uriStr = vscode.Uri.file(f.file_path).toString();
        if (!byFile.has(uriStr)) {
            byFile.set(uriStr, []);
        }
        byFile.get(uriStr)!.push(f);
    }

    diagnosticCollection.clear();
    for (const [uriStr, fileFindings] of byFile.entries()) {
        applyDiagnostics(fileFindings, vscode.Uri.parse(uriStr));
    }

    const activeEditor = vscode.window.activeTextEditor;
    if (activeEditor) {
        const activeFileFindings = filtered.filter(f => f.file_path === activeEditor.document.fileName);
        updateDecorationsForEditor(activeFileFindings);
    }

    explorerProvider.refresh();
    updateStatusBar();
}

async function runDaemonDidSave(
    document: vscode.TextDocument,
    context: vscode.ExtensionContext
): Promise<void> {
    const folder = vscode.workspace.getWorkspaceFolder(document.uri);
    if (!folder) return;
    try {
        const client = await ensureDaemonReady(folder.uri.fsPath, context);
        if (!client) return;
        const result = await client.request('did_save', { files: [document.fileName] });
        const findings = (result?.findings || []) as TaintFlowFinding[];
        applyWorkspaceFindings(findings);
    } catch (e) {
        console.warn('TaintFlow Daemon did_save fallback to CLI:', e);
        daemonClient?.dispose();
        daemonClient = undefined;
        await runScanForDocument(document, context);
    }
}

async function showKnowledgeGapsCommand(context: vscode.ExtensionContext): Promise<void> {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders || folders.length === 0) {
        vscode.window.showWarningMessage('TaintFlow: No workspace folder open.');
        return;
    }
    if (!knowledgeGapsChannel) {
        knowledgeGapsChannel = vscode.window.createOutputChannel('TaintFlow Knowledge Gaps');
    }
    const channel = knowledgeGapsChannel;
    channel.clear();
    channel.show(true);

    for (const folder of folders) {
        const wsPath = folder.uri.fsPath;
        channel.appendLine(`=== Knowledge Gaps: ${wsPath} ===`);
        try {
            if (isPersistentDaemonEnabled()) {
                const client = await ensureDaemonReady(wsPath, context);
                if (client) {
                    const res = await client.request('gaps');
                    channel.appendLine(res?.report || 'No gap data returned.');
                    continue;
                }
            }
        } catch (e) {
            channel.appendLine(`[daemon fallback: ${e}]`);
        }

        const binaryPath = resolveBinaryPath(context);
        if (!fs.existsSync(binaryPath)) {
            channel.appendLine(`Binary not found at ${binaryPath}`);
            continue;
        }
        await new Promise<void>(resolve => {
            cp.exec(`"${binaryPath}" gaps "${wsPath}"`, { maxBuffer: 1024 * 1024 * 10 }, (err, stdout, stderr) => {
                if (err && !stdout) {
                    channel.appendLine(`Error: ${stderr || err.message}`);
                } else {
                    channel.appendLine(stdout.trim() || 'No knowledge gaps recorded.');
                }
                resolve();
            });
        });
    }
}

async function draftModelsCommand(context: vscode.ExtensionContext): Promise<void> {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders || folders.length === 0) {
        vscode.window.showWarningMessage('TaintFlow: No workspace folder open.');
        return;
    }
    const binaryPath = resolveBinaryPath(context);
    if (!fs.existsSync(binaryPath)) {
        vscode.window.showErrorMessage(`TaintFlow binary not found at ${binaryPath}`);
        return;
    }
    const wsPath = folders[0].uri.fsPath;
    const outPath = path.join(wsPath, '.taintflow', 'models', 'draft.yaml');
    fs.mkdirSync(path.dirname(outPath), { recursive: true });

    await vscode.window.withProgress(
        {
            location: vscode.ProgressLocation.Notification,
            title: 'TaintFlow: Drafting custom YAML models from knowledge gaps...',
            cancellable: false
        },
        async () => {
            await new Promise<void>((resolve) => {
                cp.execFile(
                    binaryPath,
                    ['scan', wsPath, '--format', 'json', '--draft-models', outPath],
                    { maxBuffer: 1024 * 1024 * 20 },
                    (err, _stdout, stderr) => {
                        if (err && !fs.existsSync(outPath)) {
                            vscode.window.showErrorMessage(`TaintFlow draft-models failed: ${stderr || err.message}`);
                        }
                        resolve();
                    }
                );
            });
        }
    );

    if (fs.existsSync(outPath)) {
        const doc = await vscode.workspace.openTextDocument(outPath);
        await vscode.window.showTextDocument(doc);
        vscode.window.showInformationMessage(`TaintFlow: Wrote candidate model pack to ${outPath}`);
    }
}

// ─────────────────────────────────────────────────────────────
// Language / Debounce helper
// ─────────────────────────────────────────────────────────────
function isSupportedLanguage(document: vscode.TextDocument): boolean {
    const lang = document.languageId;
    return lang === 'python' || lang === 'java';
}

function triggerDebouncedScan(document: vscode.TextDocument, context: vscode.ExtensionContext) {
    const uriStr = document.uri.toString();

    if (debounceTimers.has(uriStr)) {
        clearTimeout(debounceTimers.get(uriStr)!);
    }

    const timer = setTimeout(async () => {
        debounceTimers.delete(uriStr);
        await runScanForDocument(document, context);
    }, getDebounceDelay());
    debounceTimers.set(uriStr, timer);
}

// ─────────────────────────────────────────────────────────────
// Incremental Cache Helpers
// ─────────────────────────────────────────────────────────────
function getCache(context: vscode.ExtensionContext): Record<string, CacheEntry> {
    return context.workspaceState.get<Record<string, CacheEntry>>('taintflowCache', {});
}

function setCache(context: vscode.ExtensionContext, cache: Record<string, CacheEntry>): void {
    context.workspaceState.update('taintflowCache', cache);
}

// ─────────────────────────────────────────────────────────────
// Scanner invocation
// ─────────────────────────────────────────────────────────────
async function runScanForDocument(
    document: vscode.TextDocument,
    context: vscode.ExtensionContext
): Promise<void> {
    const uriStr = document.uri.toString();
    const startTime = Date.now();

    // Check if filename matches ignored files setting pattern
    const relativePath = vscode.workspace.asRelativePath(document.fileName);
    const ignoredFilesPatterns = getIgnoredFiles();
    if (ignoredFilesPatterns.some(pat => {
        const regex = new RegExp(pat.replace(/\*/g, '.*').replace(/\?/g, '.'));
        return regex.test(relativePath) || regex.test(document.fileName);
    })) {
        console.log(`TaintFlow SAST: Bypassed scan for ignored file ${relativePath}`);
        return;
    }

    // ─────────────────────────────────────────────────────────────
    // Incremental Cache Check (Hash cache)
    // ─────────────────────────────────────────────────────────────
    const documentText = document.getText();
    const docHash = crypto.createHash('sha256').update(documentText).digest('hex');
    const cache = getCache(context);
    const cachedEntry = cache[document.fileName];

    if (cachedEntry && cachedEntry.hash === docHash) {
        // Cache Hit!
        performanceMetrics.cacheHits++;
        performanceMetrics.lastScanTimeMs = Date.now() - startTime;
        console.log(`TaintFlow SAST: Cache HIT for ${document.fileName} in ${performanceMetrics.lastScanTimeMs}ms`);
        
        // Restore cached findings
        const filteredCached = filterFindingsBySettings(cachedEntry.findings);
        currentFindings = currentFindings.filter(f => f.file_path !== document.fileName);
        currentFindings.push(...filteredCached);

        applyDiagnostics(filteredCached, document.uri);
        updateDecorationsForEditor(filteredCached);
        explorerProvider.refresh();
        updateStatusBar();
        savePerformanceLog(context);
        return;
    }

    // Cache Miss!
    performanceMetrics.cacheMisses++;

    // Kill active process for this document if running
    if (activeProcesses.has(uriStr)) {
        try { activeProcesses.get(uriStr)!.kill(); } catch (e) {}
        activeProcesses.delete(uriStr);
    }

    // Resolve binary path
    let binaryPath = getCustomCliPath();
    if (!binaryPath || !fs.existsSync(binaryPath)) {
        const extensionPath = context.extensionPath;
        let binaryName = '';
        if (process.platform === 'win32') {
            binaryName = 'taintflow-cli.exe';
        } else if (process.platform === 'darwin') {
            binaryName = 'taintflow-cli-macos';
        } else {
            binaryName = 'taintflow-cli-linux';
        }
        binaryPath = path.join(extensionPath, 'bin', binaryName);
    }

    if (!fs.existsSync(binaryPath)) {
        console.error(`TaintFlow SAST: Binary not found at ${binaryPath}`);
        return;
    }

    // Create a temporary file in the OS temp directory to scan live contents
    const tempDir = os.tmpdir();
    const ext = path.extname(document.fileName);
    const tempFilePath = path.join(tempDir, `taintflow_temp_${Date.now()}_${path.basename(document.fileName, ext)}${ext}`);

    try {
        fs.writeFileSync(tempFilePath, documentText, 'utf8');
    } catch (e) {
        console.error('TaintFlow SAST: Failed to write temp file:', e);
        return;
    }

    const cmd = `"${binaryPath}" scan "${tempFilePath}" --format json${getIntelCliArgsSuffix()}`;
    
    const proc = cp.exec(cmd, { maxBuffer: 1024 * 1024 * 10 }, (err, stdout, stderr) => {
        // Clean up temp file
        try {
            if (fs.existsSync(tempFilePath)) {
                fs.unlinkSync(tempFilePath);
            }
        } catch (e) {}

        // Remove from active processes
        if (activeProcesses.get(uriStr) === proc) {
            activeProcesses.delete(uriStr);
        }

        if (err && !stdout) {
            console.error('TaintFlow SAST scan error:', stderr);
            return;
        }

        try {
            const parsed = JSON.parse(stdout.trim());
            const rawFindings = (parsed.findings || []) as TaintFlowFinding[];
            
            // Map the temporary file path in findings back to the actual document path
            const resolvedFindings = rawFindings.map(f => {
                f.file_path = document.fileName;
                if (f.code_flow_path) {
                    f.code_flow_path = f.code_flow_path.map(step => {
                        if (step.file_path.includes('taintflow_temp_')) {
                            step.file_path = document.fileName;
                        }
                        return step;
                    });
                }
                return f;
            });

            // Save to Incremental Cache
            cache[document.fileName] = {
                hash: docHash,
                findings: resolvedFindings
            };
            setCache(context, cache);

            // Filter findings by settings (severity, ignored rules)
            const filteredFindings = filterFindingsBySettings(resolvedFindings);

            // Update global findings list
            currentFindings = currentFindings.filter(f => f.file_path !== document.fileName);
            currentFindings.push(...filteredFindings);

            applyDiagnostics(filteredFindings, document.uri);
            updateDecorationsForEditor(filteredFindings);
            explorerProvider.refresh();
            updateStatusBar();

            // Track performance timing
            performanceMetrics.lastScanTimeMs = Date.now() - startTime;
            performanceMetrics.totalFilesScanned = Object.keys(cache).length;
            savePerformanceLog(context);

            // Auto-open Problems panel only the first time a HIGH/CRITICAL issue is detected
            if (!problemsPanelOpenedThisSession && filteredFindings.some(f => f.severity === 'HIGH' || f.severity === 'CRITICAL')) {
                problemsPanelOpenedThisSession = true;
                vscode.commands.executeCommand('workbench.action.problems.focus');
            }
        } catch (e) {
            console.error('TaintFlow SAST: Failed to parse output:', e);
        }
    });

    activeProcesses.set(uriStr, proc);
}

// Filter helper
function filterFindingsBySettings(findings: TaintFlowFinding[]): TaintFlowFinding[] {
    const sevThreshold = severityLevel(getSeverityThreshold());
    const ignoredRules = getIgnoredRules();

    return findings.filter(f => {
        // Filter by ignored rule IDs
        if (ignoredRules.some(r => r.toUpperCase() === f.cwe.toUpperCase())) {
            return false;
        }
        // Filter by minimum severity
        return severityLevel(f.severity) >= sevThreshold;
    });
}

function severityLevel(s: string): number {
    switch (s.toUpperCase()) {
        case 'CRITICAL': return 4;
        case 'HIGH':     return 3;
        case 'MEDIUM':   return 2;
        case 'LOW':      return 1;
        default:         return 0;
    }
}

// ─────────────────────────────────────────────────────────────
// Performance Logger (Stored in extension Storage URI)
// ─────────────────────────────────────────────────────────────
function savePerformanceLog(context: vscode.ExtensionContext) {
    if (!context.storageUri) return;
    try {
        if (!fs.existsSync(context.storageUri.fsPath)) {
            fs.mkdirSync(context.storageUri.fsPath, { recursive: true });
        }
        const perfPath = path.join(context.storageUri.fsPath, 'performance.json');
        fs.writeFileSync(perfPath, JSON.stringify({
            ...performanceMetrics,
            timestamp: new Date().toISOString()
        }, null, 2), 'utf8');
    } catch (e) {
        console.error('TaintFlow SAST: Failed to save performance log:', e);
    }
}

async function scanWorkspacePath(
    workspacePath: string,
    context: vscode.ExtensionContext
): Promise<void> {
    let binaryPath = getCustomCliPath();
    if (!binaryPath || !fs.existsSync(binaryPath)) {
        const extensionPath = context.extensionPath;
        let binaryName = '';
        if (process.platform === 'win32') {
            binaryName = 'taintflow-cli.exe';
        } else if (process.platform === 'darwin') {
            binaryName = 'taintflow-cli-macos';
        } else {
            binaryName = 'taintflow-cli-linux';
        }
        binaryPath = path.join(extensionPath, 'bin', binaryName);
    }

    if (!fs.existsSync(binaryPath)) {
        vscode.window.showErrorMessage(`TaintFlow SAST: Binary not found at ${binaryPath}`);
        return;
    }

    return vscode.window.withProgress(
        {
            location: vscode.ProgressLocation.Notification,
            title: `TaintFlow SAST: Scanning workspace…`,
            cancellable: false,
        },
        async () => {
            return new Promise<void>(async (resolve) => {
                const startTime = Date.now();

                try {
                    const daemon = await ensureDaemonReady(workspacePath, context);
                    if (daemon) {
                        const parsed = await daemon.request('scan_workspace');
                        const findings = (parsed?.findings || []) as TaintFlowFinding[];
                        applyWorkspaceFindings(findings);
                        performanceMetrics.lastScanTimeMs = Date.now() - startTime;
                        savePerformanceLog(context);
                        resolve();
                        return;
                    }
                } catch (e) {
                    console.warn('TaintFlow Daemon scan_workspace failed, falling back to CLI:', e);
                    daemonClient?.dispose();
                    daemonClient = undefined;
                }

                const cmd = `"${binaryPath}" scan "${workspacePath}" --format json${getIntelCliArgsSuffix()}`;
                cp.exec(cmd, { maxBuffer: 1024 * 1024 * 30 }, (err, stdout, stderr) => {
                    if (err && !stdout) {
                        console.error('TaintFlow SAST workspace scan error:', stderr);
                        vscode.window.showErrorMessage('TaintFlow SAST: Scan failed.');
                        resolve();
                        return;
                    }

                    try {
                        const parsed = JSON.parse(stdout.trim());
                        const findings = (parsed.findings || []) as TaintFlowFinding[];
                        
                        // Populate cache with scanned files
                        const cache = getCache(context);
                        const groupedByFile = new Map<string, TaintFlowFinding[]>();
                        for (const f of findings) {
                            if (!groupedByFile.has(f.file_path)) {
                                groupedByFile.set(f.file_path, []);
                            }
                            groupedByFile.get(f.file_path)!.push(f);
                        }

                        // Update cache & files list
                        for (const [filePath, fileFindings] of groupedByFile.entries()) {
                            if (fs.existsSync(filePath)) {
                                try {
                                    const text = fs.readFileSync(filePath, 'utf8');
                                    const hash = crypto.createHash('sha256').update(text).digest('hex');
                                    cache[filePath] = { hash, findings: fileFindings };
                                } catch (e) {}
                            }
                        }
                        setCache(context, cache);

                        const filtered = filterFindingsBySettings(findings);
                        currentFindings = filtered;

                        // Group filtered findings by file URI
                        const byFile = new Map<string, TaintFlowFinding[]>();
                        for (const f of filtered) {
                            const uriStr = vscode.Uri.file(f.file_path).toString();
                            if (!byFile.has(uriStr)) {
                                byFile.set(uriStr, []);
                            }
                            byFile.get(uriStr)!.push(f);
                        }

                        // Apply to diagnostic collection
                        diagnosticCollection.clear();
                        for (const [uriStr, fileFindings] of byFile.entries()) {
                            applyDiagnostics(fileFindings, vscode.Uri.parse(uriStr));
                        }

                        // Trigger decorations refresh for current editor
                        const activeEditor = vscode.window.activeTextEditor;
                        if (activeEditor) {
                            const activeFileFindings = filtered.filter(f => f.file_path === activeEditor.document.fileName);
                            updateDecorationsForEditor(activeFileFindings);
                        }

                        explorerProvider.refresh();
                        updateStatusBar();

                        performanceMetrics.lastScanTimeMs = Date.now() - startTime;
                        performanceMetrics.totalFilesScanned = Object.keys(cache).length;
                        savePerformanceLog(context);

                        // Generate beautiful report
                        const folders = vscode.workspace.workspaceFolders;
                        if (folders && folders.length > 0) {
                            const reportPath = path.join(folders[0].uri.fsPath, 'report.html');
                            writeHtmlReportFile(filtered, reportPath);
                        }

                        vscode.window.showInformationMessage(
                            `TaintFlow SAST: Scan complete. Found ${filtered.length} issues. report.html written to workspace root.`
                        );
                    } catch (e) {
                        console.error('TaintFlow SAST: Failed to parse workspace scan output:', e);
                        vscode.window.showErrorMessage('TaintFlow SAST: Failed to parse scan report.');
                    }
                    resolve();
                });
            });
        }
    );
}

// ─────────────────────────────────────────────────────────────
// Diagnostics and Status Bar
// ─────────────────────────────────────────────────────────────
function applyDiagnostics(
    findings: TaintFlowFinding[],
    targetUri: vscode.Uri
): void {
    const diagnostics: vscode.Diagnostic[] = [];

    for (const finding of findings) {
        const lineNo = Math.max(0, (finding.line_number ?? 1) - 1);
        const range  = new vscode.Range(lineNo, 0, lineNo, Number.MAX_SAFE_INTEGER);

        const severity = SEVERITY_MAP[finding.severity?.toUpperCase()] ??
            vscode.DiagnosticSeverity.Warning;

        const intelBadge = finding.provenance
            ? ` [${finding.provenance === 'intel' ? 'Intel' : finding.provenance}${finding.trust_level ? ` · ${finding.trust_level}` : ''}]`
            : (finding.trust_level ? ` [${finding.trust_level}]` : '');

        const diag = new vscode.Diagnostic(
            range,
            `[${finding.cwe}]${intelBadge} ${finding.title}: ${finding.description}`,
            severity
        );
        diag.source = 'TaintFlow SAST';
        diag.code   = {
            value: finding.cwe,
            target: vscode.Uri.parse(`https://cwe.mitre.org/data/definitions/${finding.cwe.replace(/^CWE-?/i, '')}.html`)
        };

        const related: vscode.DiagnosticRelatedInformation[] = [];
        if (finding.code_flow_path && finding.code_flow_path.length > 0) {
            const totalSteps = finding.code_flow_path.length;
            for (let si = 0; si < totalSteps; si++) {
                const step = finding.code_flow_path[si];
                let stepUri = targetUri;
                if (step.file_path && !step.file_path.includes('taintflow_temp_')) {
                    stepUri = vscode.Uri.file(step.file_path);
                }
                const stepLine = Math.max(0, (step.line_number || 1) - 1);
                const stepRange = new vscode.Range(stepLine, 0, stepLine, Number.MAX_SAFE_INTEGER);
                const role =
                    si === 0 ? 'Source' : si === totalSteps - 1 ? 'Sink' : 'Propagates via';
                related.push(
                    new vscode.DiagnosticRelatedInformation(
                        new vscode.Location(stepUri, stepRange),
                        `${role}: ${step.message}`
                    )
                );
            }
        }
        if (finding.witness && finding.witness.length > 0) {
            for (const wLine of finding.witness) {
                let wUri = targetUri;
                let wRange = range;
                const locMatch = wLine.match(/^(.*?):L(\d+)\b/);
                if (locMatch && locMatch[1] && !locMatch[1].includes('taintflow_temp_') && fs.existsSync(locMatch[1])) {
                    wUri = vscode.Uri.file(locMatch[1]);
                    const ln = Math.max(0, parseInt(locMatch[2], 10) - 1);
                    wRange = new vscode.Range(ln, 0, ln, Number.MAX_SAFE_INTEGER);
                }
                related.push(
                    new vscode.DiagnosticRelatedInformation(
                        new vscode.Location(wUri, wRange),
                        wLine
                    )
                );
            }
        }
        if (related.length > 0) {
            diag.relatedInformation = related;
        }

        diagnostics.push(diag);
    }

    diagnosticCollection.set(targetUri, diagnostics);
}

function updateStatusBar() {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const f of currentFindings) {
        const sev = f.severity?.toUpperCase() || 'LOW';
        if (sev in counts) {
            counts[sev as keyof typeof counts]++;
        } else {
            counts.LOW++;
        }
    }
    
    const parts: string[] = [];
    if (counts.CRITICAL > 0) parts.push(`Crit: ${counts.CRITICAL}`);
    if (counts.HIGH > 0) parts.push(`High: ${counts.HIGH}`);
    if (counts.MEDIUM > 0) parts.push(`Med: ${counts.MEDIUM}`);
    if (counts.LOW > 0) parts.push(`Low: ${counts.LOW}`);

    if (parts.length > 0) {
        statusBarItem.text = `$(shield) TaintFlow | ${parts.join(' | ')}`;
    } else {
        statusBarItem.text = `$(shield) TaintFlow | Clean`;
    }
}

// ─────────────────────────────────────────────────────────────
// Live Inline Decorations
// ─────────────────────────────────────────────────────────────
function updateDecorationsForEditor(findings: TaintFlowFinding[]) {
    const editor = vscode.window.activeTextEditor;
    if (!editor) return;

    const criticalRanges: vscode.DecorationOptions[] = [];
    const highRanges: vscode.DecorationOptions[] = [];
    const mediumRanges: vscode.DecorationOptions[] = [];
    const lowRanges: vscode.DecorationOptions[] = [];

    for (const f of findings) {
        const lineNo = Math.max(0, (f.line_number ?? 1) - 1);
        const range = new vscode.Range(lineNo, 0, lineNo, Number.MAX_SAFE_INTEGER);

        const decorationOpt: vscode.DecorationOptions = {
            range: range,
            hoverMessage: `[${f.cwe}] ${f.title}`,
            renderOptions: {
                after: {
                    contentText: `  ⚠ ${f.severity.toUpperCase()} | ${f.title}`,
                    color: SEVERITY_COLORS[f.severity.toUpperCase()] || 'red',
                    fontStyle: 'italic',
                    fontWeight: 'bold',
                    margin: '0 0 0 20px'
                }
            }
        };

        switch (f.severity.toUpperCase()) {
            case 'CRITICAL':
                criticalRanges.push(decorationOpt);
                break;
            case 'HIGH':
                highRanges.push(decorationOpt);
                break;
            case 'MEDIUM':
                mediumRanges.push(decorationOpt);
                break;
            case 'LOW':
            default:
                lowRanges.push(decorationOpt);
                break;
        }
    }

    editor.setDecorations(criticalDecorationType, criticalRanges);
    editor.setDecorations(highDecorationType, highRanges);
    editor.setDecorations(mediumDecorationType, mediumRanges);
    editor.setDecorations(lowDecorationType, lowRanges);
}

// ─────────────────────────────────────────────────────────────
// CodeLens Provider (High and Critical only)
// ─────────────────────────────────────────────────────────────
class TaintFlowCodeLensProvider implements vscode.CodeLensProvider {
    provideCodeLenses(
        document: vscode.TextDocument
    ): vscode.ProviderResult<vscode.CodeLens[]> {
        const lenses: vscode.CodeLens[] = [];
        const fileFindings = currentFindings.filter(f => f.file_path === document.fileName);

        for (const f of fileFindings) {
            // Only show CodeLens for High and Critical findings
            if (f.severity !== 'HIGH' && f.severity !== 'CRITICAL') {
                continue;
            }

            const lineNo = Math.max(0, f.line_number - 1);
            const range = new vscode.Range(lineNo, 0, lineNo, 0);

            // Title CodeLens
            lenses.push(new vscode.CodeLens(range, {
                title: `🛡 TaintFlow SAST | ${f.severity} • ${f.cwe}`,
                command: ''
            }));

            // Action: View Trace CodeLens
            if (f.code_flow_path && f.code_flow_path.length > 0) {
                lenses.push(new vscode.CodeLens(range, {
                    title: `View Taint Trace`,
                    command: 'taintflow.jumpToLine',
                    arguments: [f.code_flow_path[0].file_path, f.code_flow_path[0].line_number]
                }));
            }

            // Action: Explain CodeLens
            lenses.push(new vscode.CodeLens(range, {
                title: `Explain`,
                command: 'taintflow.explainFinding',
                arguments: [JSON.stringify(f)]
            }));
        }

        return lenses;
    }
}

// ─────────────────────────────────────────────────────────────
// CodeAction Provider (Quick Fixes)
// ─────────────────────────────────────────────────────────────
class TaintFlowCodeActionProvider implements vscode.CodeActionProvider {
    provideCodeActions(
        document: vscode.TextDocument,
        range: vscode.Range | vscode.Selection,
        context: vscode.CodeActionContext
    ): vscode.ProviderResult<vscode.CodeAction[]> {
        const actions: vscode.CodeAction[] = [];
        const fileFindings = currentFindings.filter(f => f.file_path === document.fileName);

        for (const f of fileFindings) {
            const findingLine = Math.max(0, f.line_number - 1);
            // Show actions if range overlaps finding line
            if (range.start.line === findingLine || range.end.line === findingLine) {
                // QuickFix: Explain Vulnerability
                const explainAction = new vscode.CodeAction('🛡 TaintFlow: Explain Vulnerability', vscode.CodeActionKind.QuickFix);
                explainAction.command = {
                    title: 'Explain Vulnerability',
                    command: 'taintflow.explainFinding',
                    arguments: [JSON.stringify(f)]
                };
                actions.push(explainAction);

                // QuickFix: View Taint Trace
                if (f.code_flow_path && f.code_flow_path.length > 0) {
                    const traceAction = new vscode.CodeAction('🛡 TaintFlow: View Taint Trace', vscode.CodeActionKind.QuickFix);
                    traceAction.command = {
                        title: 'View Taint Trace',
                        command: 'taintflow.jumpToLine',
                        arguments: [f.code_flow_path[0].file_path, f.code_flow_path[0].line_number]
                    };
                    actions.push(traceAction);
                }

                // QuickFix: Insert inline suppression comment with reason placeholder
                const cweDigits = f.cwe.replace(/^CWE-?/i, '');
                const normCwe = /^\d+$/.test(cweDigits) ? `CWE-${cweDigits}` : f.cwe.toUpperCase();
                const commentPrefix = document.languageId === 'python' ? '#' : '//';
                const lineText = document.lineAt(findingLine).text;
                const indent = lineText.match(/^\s*/)?.[0] ?? '';
                const suppressAction = new vscode.CodeAction(
                    `TaintFlow: Suppress [${normCwe}] on this line`,
                    vscode.CodeActionKind.QuickFix
                );
                const edit = new vscode.WorkspaceEdit();
                edit.insert(
                    document.uri,
                    new vscode.Position(findingLine, 0),
                    `${indent}${commentPrefix} taintflow: ignore[${normCwe}] -- TODO: reason\n`
                );
                suppressAction.edit = edit;
                suppressAction.isPreferred = false;
                actions.push(suppressAction);

                // QuickFix: Open Documentation
                const docUrl = /^\d+$/.test(cweDigits)
                    ? `https://cwe.mitre.org/data/definitions/${cweDigits}.html`
                    : 'https://cwe.mitre.org/';
                const docAction = new vscode.CodeAction(
                    `TaintFlow: View ${normCwe} Guidance`,
                    vscode.CodeActionKind.QuickFix
                );
                docAction.command = {
                    title: `View ${normCwe} Guidance`,
                    command: 'vscode.open',
                    arguments: [vscode.Uri.parse(docUrl)]
                };
                actions.push(docAction);

                // QuickFix: Ignore Finding
                const ignoreAction = new vscode.CodeAction('🛡 TaintFlow: Ignore Finding', vscode.CodeActionKind.QuickFix);
                ignoreAction.command = {
                    title: 'Ignore Finding',
                    command: 'taintflow.ignoreFinding',
                    arguments: [f.file_path, f.line_number]
                };
                actions.push(ignoreAction);
            }
        }

        return actions;
    }
}

// ─────────────────────────────────────────────────────────────
// TaintFlow Explorer View (Activity Bar)
// ─────────────────────────────────────────────────────────────
class TaintFlowExplorerProvider implements vscode.TreeDataProvider<TaintFlowTreeItem> {
    private _onDidChangeTreeData = new vscode.EventEmitter<TaintFlowTreeItem | undefined | null | void>();
    readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

    refresh(): void {
        this._onDidChangeTreeData.fire();
    }

    getTreeItem(element: TaintFlowTreeItem): vscode.TreeItem {
        return element;
    }

    getChildren(element?: TaintFlowTreeItem): vscode.ProviderResult<TaintFlowTreeItem[]> {
        if (!element) {
            // Root elements: Categories
            const categories: TaintFlowTreeItem[] = [];
            const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

            for (const sev of severities) {
                const sevFindings = currentFindings.filter(f => f.severity.toUpperCase() === sev);
                if (sevFindings.length > 0) {
                    const icon = sev === 'CRITICAL' || sev === 'HIGH' ? '🔴' : (sev === 'MEDIUM' ? '🟠' : '🔵');
                    categories.push(new TaintFlowTreeItem(
                        `${icon} ${sev} (${sevFindings.length})`,
                        vscode.TreeItemCollapsibleState.Collapsed,
                        'category',
                        undefined,
                        sevFindings.map(f => {
                            const name = path.basename(f.file_path);
                            return new TaintFlowTreeItem(
                                `[${f.cwe}] ${f.title} (${name}:${f.line_number})`,
                                f.code_flow_path && f.code_flow_path.length > 0 ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None,
                                'finding',
                                {
                                    command: 'taintflow.jumpToLine',
                                    title: 'Jump to Line',
                                    arguments: [f.file_path, f.line_number]
                                },
                                f.code_flow_path ? f.code_flow_path.map((step, idx) => {
                                    return new TaintFlowTreeItem(
                                        `${idx + 1}. ${step.message} (${path.basename(step.file_path)}:${step.line_number})`,
                                        vscode.TreeItemCollapsibleState.None,
                                        'step',
                                        {
                                            command: 'taintflow.jumpToLine',
                                            title: 'Jump to Line',
                                            arguments: [step.file_path, step.line_number]
                                        }
                                    );
                                }) : []
                            );
                        })
                    ));
                }
            }

            if (categories.length === 0) {
                return [new TaintFlowTreeItem('🛡 No vulnerabilities detected', vscode.TreeItemCollapsibleState.None, 'status')];
            }
            return categories;
        }

        return element.children;
    }
}

class TaintFlowTreeItem extends vscode.TreeItem {
    constructor(
        public readonly label: string,
        public readonly collapsibleState: vscode.TreeItemCollapsibleState,
        public readonly contextValue: string,
        public readonly command?: vscode.Command,
        public readonly children?: TaintFlowTreeItem[]
    ) {
        super(label, collapsibleState);
        this.contextValue = contextValue;
        if (contextValue === 'finding') {
            this.iconPath = new vscode.ThemeIcon('bug');
        } else if (contextValue === 'step') {
            this.iconPath = new vscode.ThemeIcon('arrow-right');
        } else if (contextValue === 'category') {
            this.iconPath = new vscode.ThemeIcon('folder-active');
        }
    }
}

// ─────────────────────────────────────────────────────────────
// WebView Explanation System (Phase 2)
// ─────────────────────────────────────────────────────────────
function openExplanationWebview(finding: TaintFlowFinding, context: vscode.ExtensionContext) {
    const panel = vscode.window.createWebviewPanel(
        'taintflowExplanation',
        `TaintFlow: Explain ${finding.cwe}`,
        vscode.ViewColumn.Two,
        { enableScripts: true }
    );

    const cweNumber = finding.cwe.replace('CWE-', '').replace('CWE', '');
    const cleanCwe = `CWE-${cweNumber}`;

    // Read documentation file if it exists, otherwise generate detailed content
    let rulesDoc = '';
    const docPath = path.join(context.extensionPath, 'docs', 'rules', `${cleanCwe}.md`);
    if (fs.existsSync(docPath)) {
        rulesDoc = fs.readFileSync(docPath, 'utf8');
    }

    panel.webview.html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>TaintFlow Explanation: ${finding.cwe}</title>
    <style>
        body {
            font-family: var(--vscode-font-family, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif);
            padding: 1.5rem;
            color: var(--vscode-editor-foreground);
            background-color: var(--vscode-editor-background);
            line-height: 1.6;
        }
        .header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-bottom: 2px solid var(--vscode-panel-border);
            padding-bottom: 1rem;
            margin-bottom: 1.5rem;
        }
        .title {
            margin: 0;
            font-size: 1.8rem;
            font-weight: bold;
            color: var(--vscode-button-background);
        }
        .badge {
            padding: 0.3rem 0.6rem;
            border-radius: 4px;
            font-weight: bold;
            text-transform: uppercase;
            font-size: 0.85rem;
        }
        .badge-critical { background-color: rgba(139, 0, 0, 0.2); color: #ff5555; border: 1px solid #ff5555; }
        .badge-high { background-color: rgba(255, 0, 0, 0.15); color: #ff3333; border: 1px solid #ff3333; }
        .badge-medium { background-color: rgba(255, 165, 0, 0.15); color: #ffaa00; border: 1px solid #ffaa00; }
        .badge-low { background-color: rgba(0, 0, 255, 0.15); color: #5555ff; border: 1px solid #5555ff; }
        
        .card {
            background-color: var(--vscode-editor-inactiveSelectionBackground, rgba(128, 128, 128, 0.1));
            border-radius: 6px;
            padding: 1.25rem;
            margin-bottom: 1.5rem;
            border-left: 4px solid var(--vscode-button-background);
        }
        h2 {
            font-size: 1.2rem;
            margin-top: 0;
            color: var(--vscode-editorSymbolKeyword-foreground, #569cd6);
        }
        pre {
            background-color: rgba(0, 0, 0, 0.2);
            padding: 1rem;
            border-radius: 4px;
            overflow-x: auto;
            font-family: var(--vscode-editor-font-family, Consolas, Monaco, monospace);
        }
        code {
            font-family: var(--vscode-editor-font-family, Consolas, Monaco, monospace);
            color: #e06c75;
        }
        .trace-list {
            margin: 0;
            padding-left: 1.2rem;
        }
        .trace-item {
            margin-bottom: 0.5rem;
            cursor: pointer;
            text-decoration: underline;
            color: var(--vscode-textLink-foreground);
        }
    </style>
</head>
<body>
    <div class="header">
        <h1 class="title">${finding.title}</h1>
        <span class="badge badge-${finding.severity.toLowerCase()}">${finding.severity}</span>
    </div>

    <div class="card">
        <h2>Vulnerability Summary</h2>
        <p><strong>CWE ID:</strong> <a href="https://cwe.mitre.org/data/definitions/${cweNumber}.html" style="color: var(--vscode-textLink-foreground);">${cleanCwe}</a></p>
        <p><strong>Description:</strong> ${finding.description}</p>
        <p><strong>Location:</strong> <code>${path.basename(finding.file_path)}:L${finding.line_number}</code></p>
    </div>

    <div class="card" style="border-left-color: var(--vscode-testing-iconPassedColor, #89d185);">
        <h2>Why is this Vulnerable?</h2>
        <p>TaintFlow detected untrusted user input entering the program and propagating through the control-flow without sanitization, finally reaching a high-risk security sink. An attacker can manipulate this flow to execute unauthorized actions on the host machine.</p>
    </div>

    ${finding.code_flow_path && finding.code_flow_path.length > 0 ? `
    <div class="card" style="border-left-color: #c586c0;">
        <h2>Taint Chain Trace Path</h2>
        <ol class="trace-list">
            ${finding.code_flow_path.map(step => `
                <li class="trace-item" onclick="jumpTo('${step.file_path.replace(/\\/g, '\\\\')}', ${step.line_number})">
                    <strong>L${step.line_number}</strong>: ${step.message} <em>(${path.basename(step.file_path)})</em>
                </li>
            `).join('')}
        </ol>
    </div>
    ` : ''}

    <div class="card" style="border-left-color: #e06c75;">
        <h2>Security Recommendations & Remediation</h2>
        <p>1. Always validate and sanitize inputs against a strict whitelist before processing.</p>
        <p>2. Avoid executing dynamic execution calls or string concatenation on security-sensitive methods.</p>
        <p>3. Use parameterized APIs, whitelisted libraries, or built-in secure frameworks (e.g. prepared queries for SQL, array arguments for subprocess execution).</p>
    </div>

    <script>
        const vscode = acquireVsCodeApi();
        function jumpTo(path, line) {
            vscode.postMessage({ command: 'jump', path: path, line: line });
        }
    </script>
</body>
</html>`;

    // Handle messages from WebView
    panel.webview.onDidReceiveMessage(msg => {
        if (msg.command === 'jump') {
            vscode.commands.executeCommand('taintflow.jumpToLine', msg.path, msg.line);
        }
    });
}

// ─────────────────────────────────────────────────────────────
// HTML Report Generation (Phase 3)
// ─────────────────────────────────────────────────────────────
function writeHtmlReportFile(findings: TaintFlowFinding[], outputFilePath: string) {
    const criticalCount = findings.filter(f => f.severity === 'CRITICAL').length;
    const highCount = findings.filter(f => f.severity === 'HIGH').length;
    const mediumCount = findings.filter(f => f.severity === 'MEDIUM').length;
    const lowCount = findings.filter(f => f.severity === 'LOW').length;
    
    const totalCount = findings.length;
    const riskScore = Math.min(100, Math.round(((criticalCount * 25) + (highCount * 15) + (mediumCount * 5)) / Math.max(1, totalCount) * 4));

    const htmlContent = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>TaintFlow SAST Security Scan Report</title>
    <style>
        :root {
            --primary: #4f46e5;
            --success: #10b981;
            --warning: #f59e0b;
            --danger: #ef4444;
            --dark-red: #8b0000;
            --background: #0f172a;
            --card-bg: #1e293b;
            --text: #f1f5f9;
            --text-secondary: #94a3b8;
            --border: #334155;
        }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background-color: var(--background);
            color: var(--text);
            margin: 0;
            padding: 2rem;
        }
        header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border);
            padding-bottom: 1.5rem;
            margin-bottom: 2rem;
        }
        h1 { margin: 0; font-size: 2rem; color: var(--text); }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2.5rem;
        }
        .stat-card {
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.5rem;
            text-align: center;
        }
        .stat-value { font-size: 2.2rem; font-weight: bold; margin-top: 0.5rem; }
        .critical { color: var(--dark-red); }
        .high { color: var(--danger); }
        .medium { color: var(--warning); }
        .low { color: var(--success); }

        .filters {
            margin-bottom: 1.5rem;
            display: flex;
            gap: 1rem;
            align-items: center;
        }
        select, input {
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            color: var(--text);
            padding: 0.5rem 1rem;
            border-radius: 6px;
            font-size: 0.9rem;
        }

        .finding-card {
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
        }
        .finding-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            border-bottom: 1px solid var(--border);
            padding-bottom: 0.75rem;
            margin-bottom: 1rem;
        }
        .finding-title { font-size: 1.2rem; font-weight: bold; margin: 0; }
        .cwe-badge {
            background-color: rgba(79, 70, 229, 0.15);
            border: 1px solid var(--primary);
            color: #818cf8;
            padding: 0.2rem 0.5rem;
            border-radius: 4px;
            font-size: 0.8rem;
            font-weight: bold;
        }
        .trace-steps {
            background-color: rgba(0, 0, 0, 0.15);
            border-radius: 6px;
            padding: 1rem;
            margin-top: 1rem;
            font-family: monospace;
            font-size: 0.9rem;
        }
        .trace-step { margin-bottom: 0.5rem; }
        .trace-step:last-child { margin-bottom: 0; }
    </style>
</head>
<body>
    <header>
        <div>
            <h1>TaintFlow SAST Security Report</h1>
            <p style="color: var(--text-secondary); margin: 0.25rem 0 0 0;">Management Executive Summary & Vulnerability Audit</p>
        </div>
        <div style="text-align: right;">
            <div style="font-weight: bold;">Risk Score: <span class="high">${riskScore}%</span></div>
            <div style="color: var(--text-secondary); font-size: 0.85rem;">Generated on: ${new Date().toLocaleDateString()}</div>
        </div>
    </header>

    <div class="stats-grid">
        <div class="stat-card" style="border-top: 4px solid var(--primary);">
            <div style="color: var(--text-secondary);">Total Issues</div>
            <div class="stat-value">${totalCount}</div>
        </div>
        <div class="stat-card" style="border-top: 4px solid var(--dark-red);">
            <div style="color: var(--text-secondary);">Critical</div>
            <div class="stat-value critical">${criticalCount}</div>
        </div>
        <div class="stat-card" style="border-top: 4px solid var(--danger);">
            <div style="color: var(--text-secondary);">High</div>
            <div class="stat-value high">${highCount}</div>
        </div>
        <div class="stat-card" style="border-top: 4px solid var(--warning);">
            <div style="color: var(--text-secondary);">Medium</div>
            <div class="stat-value medium">${mediumCount}</div>
        </div>
        <div class="stat-card" style="border-top: 4px solid var(--success);">
            <div style="color: var(--text-secondary);">Low</div>
            <div class="stat-value low">${lowCount}</div>
        </div>
    </div>

    <div class="filters">
        <label for="severityFilter">Severity:</label>
        <select id="severityFilter" onchange="filterFindings()">
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
        </select>

        <label for="searchInput" style="margin-left: 1rem;">Search:</label>
        <input type="text" id="searchInput" placeholder="Search CWE or filename..." onkeyup="filterFindings()">
    </div>

    <div id="findingsContainer">
        ${findings.map(f => `
            <div class="finding-card" data-severity="${f.severity.toUpperCase()}" data-text="${f.cwe.toLowerCase()} ${f.title.toLowerCase()} ${f.file_path.toLowerCase()}">
                <div class="finding-header">
                    <div>
                        <span class="cwe-badge">${f.cwe}</span>
                        <h2 class="finding-title" style="display: inline; margin-left: 0.5rem;">${f.title}</h2>
                    </div>
                    <span style="font-weight: bold; text-transform: uppercase;" class="${f.severity.toLowerCase()}">${f.severity}</span>
                </div>
                <p><strong>Description:</strong> ${f.description}</p>
                <p><strong>Location:</strong> <code>${f.file_path}:L${f.line_number}</code></p>
                
                ${f.code_flow_path && f.code_flow_path.length > 0 ? `
                    <div class="trace-steps">
                        <div style="font-weight: bold; margin-bottom: 0.5rem; text-transform: uppercase; color: var(--text-secondary);">Data Flow Path Trace:</div>
                        ${f.code_flow_path.map((step, idx) => `
                            <div class="trace-step">
                                ${idx + 1}. <strong>L${step.line_number}</strong>: ${step.message} <em>(${path.basename(step.file_path)})</em>
                            </div>
                        `).join('')}
                    </div>
                ` : ''}
            </div>
        `).join('')}
    </div>

    <script>
        function filterFindings() {
            const severity = document.getElementById('severityFilter').value;
            const search = document.getElementById('searchInput').value.toLowerCase();
            const cards = document.querySelectorAll('.finding-card');

            cards.forEach(card => {
                const cardSeverity = card.getAttribute('data-severity');
                const cardText = card.getAttribute('data-text');

                const severityMatch = (severity === 'ALL' || cardSeverity === severity);
                const searchMatch = (!search || cardText.includes(search));

                if (severityMatch && searchMatch) {
                    card.style.display = 'block';
                } else {
                    card.style.display = 'none';
                }
            });
        }
    </script>
</body>
</html>`;
    
    fs.writeFileSync(outputFilePath, htmlContent, 'utf8');
}

// ─────────────────────────────────────────────────────────────
// SARIF Export Command (Phase 4)
// ─────────────────────────────────────────────────────────────
async function exportSarifReport(): Promise<void> {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders || folders.length === 0) {
        vscode.window.showWarningMessage('TaintFlow SAST: No workspace folder open to export SARIF.');
        return;
    }

    const saveUri = await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(path.join(folders[0].uri.fsPath, 'taintflow-report.sarif')),
        filters: { 'SARIF JSON': ['sarif', 'json'] }
    });

    if (!saveUri) return;

    try {
        const sarifData = {
            $schema: "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
            version: "2.1.0",
            runs: [
                {
                    tool: {
                        driver: {
                            name: "TaintFlow SAST",
                            version: "1.1.0",
                            informationUri: "https://github.com/h3lium4u/TaintFlow",
                            rules: Array.from(new Set(currentFindings.map(f => f.cwe))).map(cwe => ({
                                id: cwe,
                                name: `Vulnerability detection rule for ${cwe}`,
                                helpUri: `https://cwe.mitre.org/data/definitions/${cwe.replace('CWE-', '').replace('CWE', '')}.html`
                            }))
                        }
                    },
                    results: currentFindings.map(f => {
                        const line = Math.max(1, f.line_number);
                        const relPath = vscode.workspace.asRelativePath(f.file_path);
                        return {
                            ruleId: f.cwe,
                            message: { text: f.description },
                            level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
                            locations: [
                                {
                                    physicalLocation: {
                                        artifactLocation: { uri: relPath },
                                        region: {
                                            startLine: line,
                                            startColumn: 1
                                        }
                                    }
                                }
                            ],
                            codeFlows: f.code_flow_path && f.code_flow_path.length > 0 ? [
                                {
                                    threadFlows: [
                                        {
                                            locations: f.code_flow_path.map(step => ({
                                                location: {
                                                    physicalLocation: {
                                                        artifactLocation: { uri: vscode.workspace.asRelativePath(step.file_path) },
                                                        region: { startLine: step.line_number, startColumn: 1 }
                                                    },
                                                    message: { text: step.message }
                                                }
                                            }))
                                        }
                                    ]
                                }
                            ] : undefined
                        };
                    })
                }
            ]
        };

        fs.writeFileSync(saveUri.fsPath, JSON.stringify(sarifData, null, 2), 'utf8');
        vscode.window.showInformationMessage(`TaintFlow SAST: Exported SARIF successfully to ${path.basename(saveUri.fsPath)}`);
    } catch (e) {
        vscode.window.showErrorMessage('TaintFlow SAST: Failed to export SARIF.');
    }
}

// ─────────────────────────────────────────────────────────────
// Workspace Dashboard (Phase 6)
// ─────────────────────────────────────────────────────────────
function openDashboardWebview(context: vscode.ExtensionContext) {
    const panel = vscode.window.createWebviewPanel(
        'taintflowDashboard',
        'TaintFlow SAST Dashboard',
        vscode.ViewColumn.One,
        { enableScripts: true }
    );

    const cache = getCache(context);
    const cachedFilesCount = Object.keys(cache).length;
    const hitRatio = performanceMetrics.cacheHits + performanceMetrics.cacheMisses > 0
        ? Math.round((performanceMetrics.cacheHits / (performanceMetrics.cacheHits + performanceMetrics.cacheMisses)) * 100)
        : 0;

    const criticalCount = currentFindings.filter(f => f.severity === 'CRITICAL').length;
    const highCount = currentFindings.filter(f => f.severity === 'HIGH').length;
    const mediumCount = currentFindings.filter(f => f.severity === 'MEDIUM').length;
    const lowCount = currentFindings.filter(f => f.severity === 'LOW').length;

    panel.webview.html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>TaintFlow SAST Dashboard</title>
    <style>
        body {
            font-family: var(--vscode-font-family, -apple-system, BlinkMacSystemFont, sans-serif);
            padding: 1.5rem;
            color: var(--vscode-editor-foreground);
            background-color: var(--vscode-editor-background);
            line-height: 1.6;
        }
        h1 { font-size: 1.8rem; margin-top: 0; border-bottom: 2px solid var(--vscode-panel-border); padding-bottom: 0.5rem; }
        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }
        .card {
            background-color: var(--vscode-editor-inactiveSelectionBackground, rgba(128, 128, 128, 0.1));
            border-radius: 6px;
            padding: 1.25rem;
            text-align: center;
            border: 1px solid var(--vscode-panel-border);
        }
        .card-title { font-size: 0.9rem; color: var(--vscode-descriptionForeground, #888); text-transform: uppercase; }
        .card-value { font-size: 2rem; font-weight: bold; margin-top: 0.5rem; color: var(--vscode-button-background); }
        
        .finding-list {
            width: 100%;
            border-collapse: collapse;
            margin-top: 1.5rem;
        }
        .finding-list th, .finding-list td {
            text-align: left;
            padding: 0.75rem;
            border-bottom: 1px solid var(--vscode-panel-border);
        }
        .finding-list th { background-color: rgba(128, 128, 128, 0.1); }
        .clickable { cursor: pointer; text-decoration: underline; color: var(--vscode-textLink-foreground); }
    </style>
</head>
<body>
    <h1>TaintFlow SAST Workspace Dashboard</h1>

    <div class="grid">
        <div class="card">
            <div class="card-title">Total Active Findings</div>
            <div class="card-value">${currentFindings.length}</div>
        </div>
        <div class="card">
            <div class="card-title">Scanned / Cached Files</div>
            <div class="card-value">${cachedFilesCount}</div>
        </div>
        <div class="card">
            <div class="card-title">Cache Hit Ratio</div>
            <div class="card-value">${hitRatio}%</div>
        </div>
        <div class="card">
            <div class="card-title">Last Scan Duration</div>
            <div class="card-value">${performanceMetrics.lastScanTimeMs}ms</div>
        </div>
    </div>

    <h2>Severity Distribution</h2>
    <div class="grid" style="grid-template-columns: repeat(4, 1fr);">
        <div class="card" style="border-top: 4px solid ${SEVERITY_COLORS.CRITICAL};">
            <div class="card-title">Critical</div>
            <div class="card-value" style="color: ${SEVERITY_COLORS.CRITICAL};">${criticalCount}</div>
        </div>
        <div class="card" style="border-top: 4px solid ${SEVERITY_COLORS.HIGH};">
            <div class="card-title">High</div>
            <div class="card-value" style="color: ${SEVERITY_COLORS.HIGH};">${highCount}</div>
        </div>
        <div class="card" style="border-top: 4px solid ${SEVERITY_COLORS.MEDIUM};">
            <div class="card-title">Medium</div>
            <div class="card-value" style="color: ${SEVERITY_COLORS.MEDIUM};">${mediumCount}</div>
        </div>
        <div class="card" style="border-top: 4px solid ${SEVERITY_COLORS.LOW};">
            <div class="card-title">Low</div>
            <div class="card-value" style="color: ${SEVERITY_COLORS.LOW};">${lowCount}</div>
        </div>
    </div>

    <h2>Workspace Findings</h2>
    <table class="finding-list">
        <thead>
            <tr>
                <th>Severity</th>
                <th>CWE ID</th>
                <th>Vulnerability Title</th>
                <th>File Location</th>
            </tr>
        </thead>
        <tbody>
            ${currentFindings.map(f => `
                <tr>
                    <td style="font-weight: bold; color: ${SEVERITY_COLORS[f.severity.toUpperCase()] || 'inherit'}">${f.severity}</td>
                    <td>${f.cwe}</td>
                    <td>${f.title}</td>
                    <td class="clickable" onclick="jump('${f.file_path.replace(/\\/g, '\\\\')}', ${f.line_number})">${path.basename(f.file_path)}:L${f.line_number}</td>
                </tr>
            `).join('')}
            ${currentFindings.length === 0 ? `<tr><td colspan="4" style="text-align: center; color: var(--vscode-descriptionForeground);">No findings detected in this workspace.</td></tr>` : ''}
        </tbody>
    </table>

    <script>
        const vscode = acquireVsCodeApi();
        function jump(path, line) {
            vscode.postMessage({ command: 'jump', path: path, line: line });
        }
    </script>
</body>
</html>`;

    // Handle messages
    panel.webview.onDidReceiveMessage(msg => {
        if (msg.command === 'jump') {
            vscode.commands.executeCommand('taintflow.jumpToLine', msg.path, msg.line);
        }
    });
}
