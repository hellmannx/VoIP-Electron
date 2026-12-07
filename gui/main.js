const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const { spawn } = require('child_process');
const fs = require('fs');

let mainWindow = null;
let engineProc = null;
let serverProc = null;
let engineBuffer = '';

const ROOT_DIR = path.resolve(__dirname, '..');
const ENGINE_BIN = path.join(ROOT_DIR, 'build', 'voip_engine');
const SERVER_BIN = path.join(ROOT_DIR, 'build', 'voip_server');

const IS_SMOKE_TEST = process.argv.includes('--smoke-test');
let smokeSawReady = false;
let smokeSawDevices = false;

function sendToRenderer(channel, payload) {
    if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send(channel, payload);
    }
    if (IS_SMOKE_TEST && channel === 'voip-event') {
        if (payload.event === 'ready') smokeSawReady = true;
        if (payload.event === 'devices') smokeSawDevices = true;
        if (smokeSawReady && smokeSawDevices) {
            console.log('ELECTRON SMOKE TEST PASSED:', JSON.stringify(payload));
            setTimeout(() => app.quit(), 150);
        }
    }
}

function startEngine() {
    if (engineProc) return;
    if (!fs.existsSync(ENGINE_BIN)) {
        sendToRenderer('voip-event', {
            event: 'log',
            level: 'error',
            msg: `C engine binary not found at ${ENGINE_BIN}. Run "make" first.`
        });
        return;
    }

    const args = [];
    if (process.argv.includes('--tone') || process.env.VOIP_TONE === '1') {
        args.push('--tone');
    }

    engineProc = spawn(ENGINE_BIN, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    engineBuffer = '';

    engineProc.stdout.on('data', (chunk) => {
        engineBuffer += chunk.toString('utf8');
        let idx;
        while ((idx = engineBuffer.indexOf('\n')) !== -1) {
            const line = engineBuffer.slice(0, idx).trim();
            engineBuffer = engineBuffer.slice(idx + 1);
            if (!line) continue;
            try {
                const ev = JSON.parse(line);
                sendToRenderer('voip-event', ev);
            } catch (err) {
                sendToRenderer('voip-event', {
                    event: 'log',
                    level: 'warn',
                    msg: `Engine raw: ${line}`
                });
            }
        }
    });

    engineProc.stderr.on('data', (chunk) => {
        const text = chunk.toString('utf8').trim();
        if (text) {
            sendToRenderer('voip-event', { event: 'log', level: 'warn', msg: text });
        }
    });

    engineProc.on('exit', (code, sig) => {
        engineProc = null;
        sendToRenderer('voip-event', {
            event: 'log',
            level: 'error',
            msg: `voip_engine exited (code=${code}, signal=${sig})`
        });
    });
}

function sendEngineCmd(cmdObj) {
    if (!engineProc || !engineProc.stdin.writable) {
        sendToRenderer('voip-event', {
            event: 'log',
            level: 'error',
            msg: 'C engine is not running'
        });
        return false;
    }
    engineProc.stdin.write(JSON.stringify(cmdObj) + '\n');
    return true;
}

function createWindow() {
    mainWindow = new BrowserWindow({
        width: 1180,
        height: 820,
        minWidth: 960,
        minHeight: 680,
        show: !IS_SMOKE_TEST,
        backgroundColor: '#0b0f17',
        title: 'VoIP SRTP · P2P Encrypted Voice',
        webPreferences: {
            preload: path.join(__dirname, 'preload.js'),
            contextIsolation: true,
            nodeIntegration: false
        }
    });

    mainWindow.loadFile(path.join(__dirname, 'src', 'index.html'));
    mainWindow.webContents.on('did-finish-load', () => {
        startEngine();
        setTimeout(() => sendEngineCmd({ cmd: 'list_devices' }), 150);
    });
}

ipcMain.handle('voip:cmd', async (_evt, cmdObj) => {
    return sendEngineCmd(cmdObj);
});

ipcMain.handle('voip:start-server', async (_evt, { udpPort, sigPort }) => {
    if (serverProc) return { running: true, pid: serverProc.pid };
    if (!fs.existsSync(SERVER_BIN)) {
        return { running: false, error: 'voip_server binary not found' };
    }
    const uPort = String(udpPort || 10000);
    const sPort = String(sigPort || 10001);
    serverProc = spawn(SERVER_BIN, ['-u', uPort, '-s', sPort], {
        stdio: ['ignore', 'pipe', 'pipe']
    });

    serverProc.stderr.on('data', (chunk) => {
        const text = chunk.toString('utf8').trim();
        if (text) {
            sendToRenderer('voip-event', { event: 'log', level: 'info', msg: text });
        }
    });

    serverProc.on('exit', (code) => {
        serverProc = null;
        sendToRenderer('server-status', { running: false, code });
    });

    sendToRenderer('server-status', { running: true, udpPort: uPort, sigPort: sPort });
    return { running: true, pid: serverProc.pid };
});

ipcMain.handle('voip:stop-server', async () => {
    if (serverProc) {
        serverProc.kill('SIGTERM');
        serverProc = null;
    }
    sendToRenderer('server-status', { running: false });
    return { running: false };
});

app.whenReady().then(() => {
    createWindow();
    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
});

app.on('before-quit', () => {
    if (engineProc) {
        try { sendEngineCmd({ cmd: 'quit' }); } catch (_) {}
        setTimeout(() => { if (engineProc) engineProc.kill('SIGTERM'); }, 200);
    }
    if (serverProc) {
        serverProc.kill('SIGTERM');
        serverProc = null;
    }
});

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
});
