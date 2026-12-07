const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('voipApi', {
    sendCommand: (cmdObj) => ipcRenderer.invoke('voip:cmd', cmdObj),
    startLocalServer: (udpPort, sigPort) =>
        ipcRenderer.invoke('voip:start-server', { udpPort, sigPort }),
    stopLocalServer: () => ipcRenderer.invoke('voip:stop-server'),
    onEvent: (cb) => {
        const handler = (_evt, payload) => cb(payload);
        ipcRenderer.on('voip-event', handler);
        return () => ipcRenderer.removeListener('voip-event', handler);
    },
    onServerStatus: (cb) => {
        const handler = (_evt, payload) => cb(payload);
        ipcRenderer.on('server-status', handler);
        return () => ipcRenderer.removeListener('server-status', handler);
    }
});
