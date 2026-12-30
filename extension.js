const path = require('path');
const fs = require('fs');
const vscode = require('vscode');
const { execFileSync } = require('child_process');
const { LanguageClient, CloseAction, ErrorAction } = require('vscode-languageclient/node');

let client;

function toVscodePosition(value) {
    const line = Number(value && value.line);
    const character = Number(value && value.character);
    return new vscode.Position(
        Number.isFinite(line) ? line : 0,
        Number.isFinite(character) ? character : 0
    );
}

function toVscodeLocation(value) {
    if (!value || typeof value !== 'object') {
        return value;
    }
    const rangeValue = value.range || {};
    const uri = typeof value.uri === 'string' ? vscode.Uri.parse(value.uri) : value.uri;
    return new vscode.Location(
        uri,
        new vscode.Range(toVscodePosition(rangeValue.start), toVscodePosition(rangeValue.end))
    );
}

function convertCodeLensArguments(lens) {
    const command = lens && lens.command;
    if (!command || command.command !== 'editor.action.showReferences') {
        return lens;
    }
    const args = command.arguments;
    if (!Array.isArray(args) || args.length < 3 || typeof args[0] !== 'string') {
        return lens;
    }
    const locations = Array.isArray(args[2]) ? args[2].map(toVscodeLocation) : [];
    command.arguments = [
        vscode.Uri.parse(args[0]),
        toVscodePosition(args[1]),
        locations
    ];
    return lens;
}

function readYtlSettings() {
    const config = vscode.workspace.getConfiguration('ytl');
    return {
        language: config.get('language', 'en'),
        inlayHints: {
            mode: config.get('inlayHints.mode', 'on')
        },
        codeLens: {
            enabled: config.get('codeLens.enabled', true)
        }
    };
}

function normalizePathEntry(entry, platform) {
    let cleaned = String(entry || '').trim().replace(/^"(.*)"$/, '$1');
    if (!cleaned) {
        return '';
    }
    cleaned = cleaned.replace(/[\\/]+$/, '');
    return platform === 'win32' ? cleaned.replace(/\//g, '\\').toLowerCase() : cleaned;
}

function pathListContains(list, target, platform) {
    const normalizedTarget = normalizePathEntry(target, platform);
    if (!normalizedTarget) {
        return false;
    }
    const entries = String(list || '')
        .split(platform === 'win32' ? ';' : path.delimiter)
        .map(entry => normalizePathEntry(entry, platform));
    return entries.includes(normalizedTarget);
}

function readWindowsUserPath() {
    const script = [
        '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8;',
        "$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment');",
        'if ($null -eq $key) { exit 0 };',
        "$value = $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames);",
        '$key.Close();',
        'if ($null -ne $value) { [Console]::Out.Write($value) }'
    ].join(' ');
    const output = execFileSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', script],
        { encoding: 'utf8', windowsHide: true }
    );
    return output;
}

function writeWindowsUserPath(value) {
    const script = [
        "$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment');",
        "$key.SetValue('Path', $env:YTL_USER_PATH_VALUE, [Microsoft.Win32.RegistryValueKind]::ExpandString);",
        '$key.Close();'
    ].join(' ');
    execFileSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', script],
        {
            encoding: 'utf8',
            windowsHide: true,
            stdio: 'pipe',
            env: { ...process.env, YTL_USER_PATH_VALUE: value }
        }
    );
}

function addCliToUserPath(binDir) {
    if (process.platform !== 'win32') {
        return 'unsupported';
    }
    const existing = readWindowsUserPath();
    if (pathListContains(existing, binDir, process.platform)) {
        const current = process.env.PATH || '';
        if (!pathListContains(current, binDir, process.platform)) {
            process.env.PATH = `${binDir}${path.delimiter}${current}`;
        }
        return 'already-present';
    }
    const trimmed = existing.replace(/;+$/, '');
    const next = trimmed ? `${trimmed};${binDir}` : binDir;
    writeWindowsUserPath(next);
    const current = process.env.PATH || '';
    if (!pathListContains(current, binDir, process.platform)) {
        process.env.PATH = `${binDir}${path.delimiter}${current}`;
    }
    return 'added';
}

function quotePowerShellDoubleQuoted(value) {
    return String(value)
        .replace(/`/g, '``')
        .replace(/"/g, '`"')
        .replace(/\$/g, '`$');
}

function buildPowerShellCompletionProfileLine(completionsPath) {
    const quoted = quotePowerShellDoubleQuoted(completionsPath);
    return `if (Test-Path "${quoted}") { . "${quoted}" }`;
}

function readPowerShellProfilePath(executable) {
    try {
        const script = [
            '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8;',
            '[Console]::Out.Write($PROFILE)'
        ].join(' ');
        const output = execFileSync(
            executable,
            ['-NoProfile', '-NonInteractive', '-Command', script],
            { encoding: 'utf8', windowsHide: true }
        );
        return String(output || '').replace(/^\uFEFF/, '').trim() || null;
    } catch (err) {
        if (err && err.code !== 'ENOENT') {
            console.error(`Failed to resolve ${executable} profile path: ${err && err.message ? err.message : err}`);
        }
        return null;
    }
}

function readProfileContent(profilePath) {
    if (!fs.existsSync(profilePath)) {
        return {
            text: '',
            encoding: 'utf8',
            bom: Buffer.from([0xEF, 0xBB, 0xBF])
        };
    }
    const buffer = fs.readFileSync(profilePath);
    if (buffer.length === 0) {
        return {
            text: '',
            encoding: 'utf8',
            bom: Buffer.from([0xEF, 0xBB, 0xBF])
        };
    }
    if (buffer.length >= 2 && buffer[0] === 0xFF && buffer[1] === 0xFE) {
        return {
            text: buffer.subarray(2).toString('utf16le'),
            encoding: 'utf16le',
            bom: Buffer.from([0xFF, 0xFE])
        };
    }
    if (buffer.length >= 2 && buffer[0] === 0xFE && buffer[1] === 0xFF) {
        const body = Buffer.from(buffer.subarray(2));
        if (body.length % 2 === 0) {
            body.swap16();
        }
        return {
            text: body.toString('utf16le'),
            encoding: 'utf16be',
            bom: Buffer.from([0xFE, 0xFF])
        };
    }
    if (buffer.length >= 3 && buffer[0] === 0xEF && buffer[1] === 0xBB && buffer[2] === 0xBF) {
        return {
            text: buffer.subarray(3).toString('utf8'),
            encoding: 'utf8',
            bom: Buffer.from([0xEF, 0xBB, 0xBF])
        };
    }
    return {
        text: buffer.toString('utf8'),
        encoding: 'utf8',
        bom: Buffer.alloc(0)
    };
}

function encodeProfileContent(state) {
    if (state.encoding === 'utf16le') {
        return Buffer.concat([state.bom, Buffer.from(state.text, 'utf16le')]);
    }
    if (state.encoding === 'utf16be') {
        const body = Buffer.from(state.text, 'utf16le');
        if (body.length % 2 === 0) {
            body.swap16();
        }
        return Buffer.concat([state.bom, body]);
    }
    return Buffer.concat([state.bom, Buffer.from(state.text, 'utf8')]);
}

function ensurePowerShellProfileSource(profilePath, completionsPath) {
    const line = buildPowerShellCompletionProfileLine(completionsPath);
    fs.mkdirSync(path.dirname(profilePath), { recursive: true });
    const state = readProfileContent(profilePath);
    if (state.text.split(/\r?\n/).some(existing => existing.trim() === line)) {
        return 'already-present';
    }
    const eol = state.text.includes('\r\n')
        ? '\r\n'
        : (process.platform === 'win32' ? '\r\n' : '\n');
    let nextText = state.text;
    if (nextText.length > 0 && !nextText.endsWith('\n')) {
        nextText += eol;
    }
    nextText += line + eol;
    state.text = nextText;
    fs.writeFileSync(profilePath, encodeProfileContent(state));
    return 'added';
}

function writePowerShellCompletions(cliBinaryPath, globalStoragePath) {
    fs.mkdirSync(globalStoragePath, { recursive: true });
    const script = execFileSync(
        cliBinaryPath,
        ['completions', 'powershell'],
        { encoding: 'utf8', windowsHide: true }
    );
    const completionsPath = path.join(globalStoragePath, 'ytl-completions.ps1');
    fs.writeFileSync(completionsPath, script, 'utf8');
    return completionsPath;
}

function setupPowerShellCompletions(cliBinaryPath, globalStoragePath) {
    const completionsPath = writePowerShellCompletions(cliBinaryPath, globalStoragePath);
    const seenProfiles = new Set();
    for (const executable of ['powershell.exe', 'pwsh.exe']) {
        const profilePath = readPowerShellProfilePath(executable);
        if (!profilePath) {
            continue;
        }
        const normalized = profilePath.toLowerCase();
        if (seenProfiles.has(normalized)) {
            continue;
        }
        seenProfiles.add(normalized);
        try {
            ensurePowerShellProfileSource(profilePath, completionsPath);
        } catch (err) {
            console.error(`Failed to update PowerShell profile ${profilePath}: ${err && err.message ? err.message : err}`);
        }
    }
    return completionsPath;
}

function activate(context) {
    const binDir = context.asAbsolutePath('bin');
    const cliBinaryName = process.platform === 'win32' ? 'ytl.exe' : 'ytl';
    const cliBinaryPath = path.join(binDir, cliBinaryName);

    if (context.environmentVariableCollection && typeof context.environmentVariableCollection.prepend === 'function') {
        try {
            context.environmentVariableCollection.prepend('PATH', binDir + path.delimiter);
        } catch (err) {
            console.error(`Failed to add YTL CLI to integrated terminal PATH: ${err && err.message ? err.message : err}`);
        }
    }

    if (process.platform === 'win32' && fs.existsSync(cliBinaryPath)) {
        try {
            if (addCliToUserPath(binDir) === 'added') {
                vscode.window.showInformationMessage(`YTL CLI added to user PATH: ${binDir}`);
            }
        } catch (err) {
            console.error(`Failed to add YTL CLI to user PATH: ${err && err.message ? err.message : err}`);
        }
        try {
            const globalStoragePath = context.globalStorageUri && context.globalStorageUri.fsPath;
            if (globalStoragePath) {
                setupPowerShellCompletions(cliBinaryPath, globalStoragePath);
            }
        } catch (err) {
            console.error(`Failed to set up PowerShell completions: ${err && err.message ? err.message : err}`);
        }
    }

    // РћРїСЂРµРґРµР»СЏРµРј РёРјСЏ Р±РёРЅР°СЂРЅРёРєР° РІ Р·Р°РІРёСЃРёРјРѕСЃС‚Рё РѕС‚ РћРЎ
    const binaryName = process.platform === 'win32' ? 'ytl-lsp.exe' : 'ytl-lsp';
    
    // РђРІС‚РѕРјР°С‚РёС‡РµСЃРєРё РЅР°С…РѕРґРёРј РїСѓС‚СЊ Рє Р±РёРЅР°СЂРЅРёРєСѓ РІРЅСѓС‚СЂРё РїР°РїРєРё СЂР°СЃС€РёСЂРµРЅРёСЏ
    const serverPath = context.asAbsolutePath(path.join('bin', binaryName));

    // РџСЂРѕРІРµСЂСЏРµРј, СЃСѓС‰РµСЃС‚РІСѓРµС‚ Р»Рё С„Р°Р№Р» СЃРµСЂРІРµСЂР°
    if (!fs.existsSync(serverPath)) {
        vscode.window.showErrorMessage(`YTL Server not found at: ${serverPath}`);
        return;
    }

    // Р”Р°РµРј РїСЂР°РІР° РЅР° Р·Р°РїСѓСЃРє РґР»СЏ Linux/macOS
    if (process.platform !== 'win32') {
        try {
            fs.chmodSync(serverPath, 0o755);
        } catch (e) {
            console.error(`Failed to chmod server binary: ${e.message}`);
        }
        if (fs.existsSync(cliBinaryPath)) {
            try {
                fs.chmodSync(cliBinaryPath, 0o755);
            } catch (e) {
                console.error(`Failed to chmod CLI binary: ${e.message}`);
            }
        }
    }

    const serverOptions = {
        run: { command: serverPath },
        debug: { command: serverPath }
    };

    // Read all YTL settings in the shape shared with the language server.
    const settings = readYtlSettings();

    const ytlWatcher = vscode.workspace.createFileSystemWatcher('**/*.ytl');
    context.subscriptions.push(ytlWatcher);

    const clientOptions = {
        documentSelector: ['ytl'],
        synchronize: {
            fileEvents: [ytlWatcher]
        },
        markdown: {
            supportHtml: true
        },
        initializationOptions: settings,
        middleware: {
            provideCodeLenses: async (document, token, next) => {
                const lenses = await next(document, token);
                if (!Array.isArray(lenses)) {
                    return lenses;
                }
                return lenses.map(convertCodeLensArguments);
            }
        },
        errorHandler: {
            error: () => ({ action: ErrorAction.Continue }),
            closed: () => ({ action: CloseAction.Restart })
        }
    };

    client = new LanguageClient(
        'ytl-lsp',
        'YTL Language Server',
        serverOptions,
        clientOptions
    );

    // Firing the refresh event on a lightweight YTL provider makes VS Code
    // re-request CodeLens from every YTL provider, including the LSP client.
    const codeLensChangeEmitter = new vscode.EventEmitter();
    const refreshCodeLenses = () => {
        codeLensChangeEmitter.fire();
    };
    const codeLensRefreshProvider = vscode.languages.registerCodeLensProvider(
        { language: 'ytl' },
        {
            provideCodeLenses: () => [],
            onDidChangeCodeLenses: codeLensChangeEmitter.event
        }
    );
    context.subscriptions.push(codeLensRefreshProvider, codeLensChangeEmitter);

    // One warning per document per extension session: the server already
    // deduplicates, this guard also protects against client restarts.
    const warnedAllowDocuments = new Set();

    const registerSecurityAllowNotifications = (languageClient) => {
        languageClient.onNotification('ytl/securityAllowWarning', (params = {}) => {
            const documentKey = params.uri || params.type || 'ytl-allow';
            if (warnedAllowDocuments.has(documentKey)) {
                return;
            }
            warnedAllowDocuments.add(documentKey);

            const lang = vscode.workspace.getConfiguration('ytl').get('language', 'en');
            const fallbackMessage = lang === 'ru'
                ? 'Р’РЅРёРјР°РЅРёРµ! РСЃРїРѕР»СЊР·РѕРІР°РЅРёРµ РґРёСЂРµРєС‚РёРІС‹ #allow РѕС‚РєР»СЋС‡Р°РµС‚ РїСЂРѕРІРµСЂРєРё Р±РµР·РѕРїР°СЃРЅРѕСЃС‚Рё Рё РјРѕР¶РµС‚ РїСЂРёРІРµСЃС‚Рё Рє СѓС‚РµС‡РєРµ РґР°РЅРЅС‹С…. Р•СЃР»Рё РІС‹ РѕРїС‹С‚РЅС‹Р№ РїРѕР»СЊР·РѕРІР°С‚РµР»СЊ Рё РїРѕРЅРёРјР°РµС‚Рµ СЂРёСЃРєРё вЂ” РІС‹ РјРѕР¶РµС‚Рµ РїСЂРѕРґРѕР»Р¶РёС‚СЊ, РЅРѕ СЂР°Р·СЂР°Р±РѕС‚С‡РёРєРё YTL РЅРµ РЅРµСЃСѓС‚ РѕС‚РІРµС‚СЃС‚РІРµРЅРЅРѕСЃС‚Рё Р·Р° РІРѕР·РјРѕР¶РЅС‹Рµ СѓС‚РµС‡РєРё РґР°РЅРЅС‹С….'
                : 'Warning! Using the #allow directive disables security checks and may lead to data leaks. If you are an experienced user and understand the risks, you may proceed, however the YTL developers are not responsible for any potential data leaks.';
            const title = params.title || 'YTL: #allow';
            const message = params.message || fallbackMessage;

            // Keep the notification visible for exactly 10 seconds.
            vscode.window.withProgress(
                {
                    location: vscode.ProgressLocation.Notification,
                    title: `${title}\n${message}`,
                    cancellable: false
                },
                () => new Promise(resolve => setTimeout(resolve, 10000))
            ).then(undefined, err => {
                console.error(`Failed to show YTL security warning: ${err && err.message ? err.message : err}`);
            });
        });
    };

    // Register before start so a didOpen notification cannot race the handler.
    registerSecurityAllowNotifications(client);

    client.start().catch(err => {
        vscode.window.showErrorMessage(`YTL LSP Error: ${err.message}`);
    });

    const notifySettingsChanged = async () => {
        if (!client) {
            return;
        }
        const currentSettings = readYtlSettings();
        try {
            await client.sendNotification('workspace/didChangeConfiguration', {
                settings: { ytl: currentSettings }
            });
        } catch (err) {
            console.error(`Failed to update YTL settings: ${err && err.message ? err.message : err}`);
        }
    };

    // VS Code only opens signature help on trigger characters while typing.
    // Re-trigger it when the cursor returns into an existing YTL template call.
    const signatureHelpDelayMs = 100;
    const documentVersions = new Map();
    let signatureHelpTimer;

    const rememberDocumentVersion = (document) => {
        if (document && document.uri) {
            documentVersions.set(document.uri.toString(), document.version);
        }
    };

    const clearSignatureHelpTimer = () => {
        if (signatureHelpTimer) {
            clearTimeout(signatureHelpTimer);
            signatureHelpTimer = undefined;
        }
    };

    const scheduleSignatureHelp = (editor) => {
        clearSignatureHelpTimer();
        if (!editor || !editor.document || editor.document.languageId !== 'ytl') {
            return;
        }

        const hintsSetting = vscode.workspace
            .getConfiguration('editor', editor.document)
            .get('parameterHints.enabled', true);
        if (
            hintsSetting === false ||
            (typeof hintsSetting === 'string' && hintsSetting.toLowerCase() !== 'on')
        ) {
            return;
        }

        const document = editor.document;
        const uri = document.uri.toString();
        const version = document.version;
        if (!editor.selections.every(selection => selection.isEmpty)) {
            return;
        }

        signatureHelpTimer = setTimeout(() => {
            signatureHelpTimer = undefined;
            const activeEditor = vscode.window.activeTextEditor;
            if (
                !activeEditor ||
                activeEditor.document.uri.toString() !== uri ||
                activeEditor.document.languageId !== 'ytl' ||
                activeEditor.document.version !== version ||
                !activeEditor.selections.every(selection => selection.isEmpty)
            ) {
                return;
            }
            vscode.commands
                .executeCommand('editor.action.triggerParameterHints')
                .then(undefined, err => {
                    console.error(
                        `Failed to trigger YTL signature help: ${err && err.message ? err.message : err}`
                    );
                });
        }, signatureHelpDelayMs);
    };

    vscode.workspace.textDocuments.forEach(rememberDocumentVersion);
    const signatureHelpDocumentOpen = vscode.workspace.onDidOpenTextDocument(rememberDocumentVersion);
    const signatureHelpDocumentClose = vscode.workspace.onDidCloseTextDocument(document => {
        if (document && document.uri) {
            documentVersions.delete(document.uri.toString());
        }
    });
    const signatureHelpSelectionListener = vscode.window.onDidChangeTextEditorSelection(event => {
        const editor = event.textEditor;
        if (!editor || !editor.document || editor.document.languageId !== 'ytl') {
            return;
        }
        const document = editor.document;
        const key = document.uri.toString();
        const previousVersion = documentVersions.get(key);
        documentVersions.set(key, document.version);

        // Typing already triggers VS Code signature help; only cursor-only moves
        // should force it to reappear after the popup was closed.
        if (previousVersion !== undefined && previousVersion !== document.version) {
            clearSignatureHelpTimer();
            return;
        }

        scheduleSignatureHelp(editor);
    });
    const signatureHelpActiveEditorListener = vscode.window.onDidChangeActiveTextEditor(editor => {
        if (!editor || !editor.document || editor.document.languageId !== 'ytl') {
            clearSignatureHelpTimer();
            return;
        }
        rememberDocumentVersion(editor.document);
        scheduleSignatureHelp(editor);
    });

    // =========================================================
    // РљРћРњРђРќР”Рђ Р”Р›РЇ Р’Р«Р‘РћР Рђ РџРћР›Р•Р™ (Р’Р«Р—Р«Р’РђР•РўРЎРЇ РР— RUST)
    // =========================================================
    const disposable = vscode.commands.registerCommand(
        'ytl.selectInheritedFields',
        async (uri, lineNumber, parentsWithFields, indent) => {
            
            // 1. РЁРђР“ РџР•Р Р’Р«Р™: Р’С‹Р±РѕСЂ СЂРѕРґРёС‚РµР»СЏ (РµСЃР»Рё РёС… РЅРµСЃРєРѕР»СЊРєРѕ)
            const parentItems = parentsWithFields.map(([parentName, fields]) => ({
                label: parentName,
                description: `${fields.length} fields available`,
                parentName: parentName
            }));

            let selectedParent = parentItems[0];

            if (parentItems.length > 1) {
                selectedParent = await vscode.window.showQuickPick(parentItems, {
                    placeHolder: 'Select parent to inherit from',
                    title: 'YTL: Choose Parent'
                });
                if (!selectedParent) return;
            }

            // 2. РќР°С…РѕРґРёРј РїРѕР»СЏ РІС‹Р±СЂР°РЅРЅРѕРіРѕ СЂРѕРґРёС‚РµР»СЏ
            const parentData = parentsWithFields.find(([name]) => name === selectedParent.parentName);
            if (!parentData) return;
            
            const fields = parentData[1];

            // 3. РЁРђР“ Р’РўРћР РћР™: Р’С‹Р±РѕСЂ РєРѕРЅРєСЂРµС‚РЅС‹С… РїРѕР»РµР№ СЂРѕРґРёС‚РµР»СЏ
            const items = fields.map(f => ({
                label: `${f[0]} ${f[1]}`,
                description: 'Inherited field',
                picked: true
            }));

            const selected = await vscode.window.showQuickPick(items, {
                canPickMany: true,
                placeHolder: `Select fields from ${selectedParent.parentName} to insert`,
                title: 'YTL: Inherit Fields'
            });

            if (!selected || selected.length === 0) {
                return;
            }

            // 4. Р’СЃС‚Р°РІР»СЏРµРј РІС‹Р±СЂР°РЅРЅС‹Рµ РїРѕР»СЏ РІ РґРѕРєСѓРјРµРЅС‚
            const textToInsert = '\n' + selected.map(s => `${indent}${s.label}\n`).join('');

            const edit = new vscode.WorkspaceEdit();
            const parsedUri = vscode.Uri.parse(uri);
            const position = new vscode.Position(lineNumber + 1, 0);

            edit.insert(parsedUri, position, textToInsert);
            await vscode.workspace.applyEdit(edit);
        }
    );

    // =========================================================
    // РљРћРњРђРќР”Рђ Р”Р›РЇ РџР•Р Р•РљР›Р®Р§Р•РќРРЇ РЇР—Р«РљРђ (EN/RU)
    // =========================================================
    const addCliPathCmd = vscode.commands.registerCommand('ytl.addCliToPath', async () => {
        if (!fs.existsSync(cliBinaryPath)) {
            vscode.window.showErrorMessage(`YTL CLI not found at: ${cliBinaryPath}`);
            return;
        }
        if (process.platform !== 'win32') {
            vscode.window.showWarningMessage(
                'Automatic system PATH setup is supported on Windows. The integrated VS Code terminal already has ytl in PATH.'
            );
            return;
        }
        try {
            const result = addCliToUserPath(binDir);
            if (result === 'added') {
                vscode.window.showInformationMessage(`YTL CLI added to user PATH: ${binDir}`);
            } else {
                vscode.window.showInformationMessage(`YTL CLI is already in user PATH: ${binDir}`);
            }
        } catch (err) {
            vscode.window.showErrorMessage(
                `Failed to add YTL CLI to user PATH: ${err && err.message ? err.message : err}`
            );
        }
    });
    const switchLangCmd = vscode.commands.registerCommand('ytl.switchLanguage', async () => {
        const config = vscode.workspace.getConfiguration('ytl');
        const currentLang = config.get('language', 'en');
        const newLang = currentLang === 'en' ? 'ru' : 'en';
        
        await config.update('language', newLang, vscode.ConfigurationTarget.Global);

        // Do not stop the server: a graceful shutdown exits with code 0 and can
        // race the restart. Ask the running server to switch language instead.
        await notifySettingsChanged();
        refreshCodeLenses();

        const message = newLang === 'ru'
            ? "YTL: РЇР·С‹Рє РїРµСЂРµРєР»СЋС‡РµРЅ РЅР° RU"
            : "YTL: Language switched to EN";
        vscode.window.showInformationMessage(message);
    });

    // РЎРѕР·РґР°РµРј РєРЅРѕРїРєСѓ РІ СЃС‚Р°С‚СѓСЃ-Р±Р°СЂРµ (РІРЅРёР·Сѓ СЃРїСЂР°РІР°)
    const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
    statusBarItem.command = 'ytl.switchLanguage';
    statusBarItem.tooltip = 'РџРµСЂРµРєР»СЋС‡РёС‚СЊ СЏР·С‹Рє YTL (EN/RU)';
    
    const updateStatusBar = () => {
        const lang = vscode.workspace.getConfiguration('ytl').get('language', 'en');
        statusBarItem.text = `$(globe) YTL: ${lang.toUpperCase()}`;
    };
    
    updateStatusBar();
    statusBarItem.show();

    // РЎР»СѓС€Р°РµРј РёР·РјРµРЅРµРЅРёСЏ РєРѕРЅС„РёРіСѓСЂР°С†РёРё РґР»СЏ РѕР±РЅРѕРІР»РµРЅРёСЏ РєРЅРѕРїРєРё Рё СЃРµСЂРІРµСЂР°
    const configListener = vscode.workspace.onDidChangeConfiguration(async (e) => {
        const affectsYtl = [
            'ytl',
            'ytl.language',
            'ytl.inlayHints',
            'ytl.inlayHints.mode',
            'ytl.codeLens',
            'ytl.codeLens.enabled'
        ].some(section => e.affectsConfiguration(section));
        if (affectsYtl) {
            updateStatusBar();
            await notifySettingsChanged();
            refreshCodeLenses();
        }
    });

    context.subscriptions.push(disposable);
    context.subscriptions.push(switchLangCmd);
    context.subscriptions.push(addCliPathCmd);
    context.subscriptions.push(statusBarItem);
    context.subscriptions.push(signatureHelpDocumentOpen);
    context.subscriptions.push(signatureHelpDocumentClose);
    context.subscriptions.push(signatureHelpSelectionListener);
    context.subscriptions.push(signatureHelpActiveEditorListener);
    context.subscriptions.push(new vscode.Disposable(clearSignatureHelpTimer));
    context.subscriptions.push(configListener);
}

function deactivate() {
    if (!client) {
        return undefined;
    }
    return client.stop();
}

module.exports = {
    activate,
    deactivate,
    convertCodeLensArguments,
    readYtlSettings,
    buildPowerShellCompletionProfileLine,
    ensurePowerShellProfileSource,
    writePowerShellCompletions,
    setupPowerShellCompletions
};
