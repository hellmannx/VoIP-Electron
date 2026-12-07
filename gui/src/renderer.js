const el = (id) => document.getElementById(id);

const state = {
  registered: false,
  peerId: '',
  callState: 'idle',
  incomingFrom: '',
  muted: false,
  deafened: false,
  localServerRunning: false,
  callStartMs: null,
  timerHandle: null
};

function appendLog(level, msg) {
  const box = el('logBox');
  const line = document.createElement('div');
  line.className = `log-line ${level || 'info'}`;
  const ts = new Date().toLocaleTimeString();
  line.textContent = `[${ts}] ${msg}`;
  box.appendChild(line);
  box.scrollTop = box.scrollHeight;
}

function updateTimer() {
  if (!state.callStartMs) {
    el('callTimer').textContent = '00:00';
    return;
  }
  const sec = Math.floor((Date.now() - state.callStartMs) / 1000);
  const mm = String(Math.floor(sec / 60)).padStart(2, '0');
  const ss = String(sec % 60).padStart(2, '0');
  el('callTimer').textContent = `${mm}:${ss}`;
}

function setCallUI(callState, data = {}) {
  state.callState = callState;
  const chip = el('callStateChip');
  chip.className = 'state-chip';
  if (callState === 'connected') chip.classList.add('connected');
  if (callState === 'punching' || callState === 'ringing' || callState === 'calling') {
    chip.classList.add('punching');
  }
  chip.textContent = callState.toUpperCase();

  const inCall = callState !== 'idle' && callState !== 'ended';
  el('hangupBtn').classList.toggle('hidden', !inCall);
  el('manualCallBtn').disabled = !state.registered || inCall;

  if (callState === 'idle' || callState === 'ended') {
    el('incomingBanner').classList.add('hidden');
    if (state.timerHandle) {
      clearInterval(state.timerHandle);
      state.timerHandle = null;
    }
    state.callStartMs = null;
    updateTimer();
    el('callPeerTitle').textContent = 'Ready for Encrypted P2P Call';
    el('callSubtext').textContent = state.registered
      ? 'Select an online peer or enter a Peer ID to start a call.'
      : 'Register with the signaling server to discover your NAT endpoint and call a peer.';
    if (callState === 'idle') {
      el('sasBadge').textContent = 'SAS: —';
      el('secSsrc').textContent = '— / —';
      el('micMeter').style.width = '0%';
      el('spkMeter').style.width = '0%';
    }
  } else if (callState === 'calling') {
    el('callPeerTitle').textContent = `Calling ${data.peer || ''}...`;
    el('callSubtext').textContent = 'Sent X25519 key & signaling INVITE. Waiting for peer response.';
  } else if (callState === 'ringing') {
    el('callPeerTitle').textContent = data.reason === 'incoming'
      ? `Incoming call from ${data.peer || ''}`
      : `Ringing ${data.peer || ''}...`;
    el('callSubtext').textContent = 'Waiting for call acceptance.';
  } else if (callState === 'punching') {
    el('incomingBanner').classList.add('hidden');
    el('callPeerTitle').textContent = `Hole Punching with ${data.peer || ''}`;
    el('callSubtext').textContent = 'Exchanging direct UDP probes to traverse NAT and establish SRTP.';
    if (data.sas) el('sasBadge').textContent = `SAS: ${data.sas}`;
    el('secSsrc').textContent = `${data.local_ssrc || '—'} / ${data.peer_ssrc || '—'}`;
  } else if (callState === 'connected') {
    el('incomingBanner').classList.add('hidden');
    el('callPeerTitle').textContent = `Connected to ${data.peer || ''}`;
    el('callSubtext').textContent = `Direct P2P SRTP stream active (${data.backend || 'audio'} · Opus)`;
    if (data.sas) el('sasBadge').textContent = `SAS: ${data.sas}`;
    el('secSsrc').textContent = `${data.local_ssrc || '—'} / ${data.peer_ssrc || '—'}`;
    if (!state.callStartMs) {
      state.callStartMs = Date.now();
      state.timerHandle = setInterval(updateTimer, 500);
    }
  }
  renderPeers(state.lastPeers || []);
}

function renderPeers(peers) {
  state.lastPeers = peers;
  const list = el('peersList');
  const others = (peers || []).filter((p) => p && p !== state.peerId);
  el('peerCount').textContent = String(others.length);
  list.innerHTML = '';

  if (others.length === 0) {
    const li = document.createElement('li');
    li.className = 'peers-empty';
    li.textContent = state.registered ? 'No other peers online' : 'Connect to view online peers';
    list.appendChild(li);
    return;
  }

  for (const p of others) {
    const li = document.createElement('li');
    li.className = 'peer-item';
    const name = document.createElement('span');
    name.className = 'peer-name';
    name.textContent = p;

    const btn = document.createElement('button');
    btn.className = 'btn btn-primary btn-sm';
    btn.textContent = 'Call';
    btn.disabled = state.callState !== 'idle';
    btn.addEventListener('click', () => startCall(p));

    li.appendChild(name);
    li.appendChild(btn);
    list.appendChild(li);
  }
}

function startCall(targetPeer) {
  if (!targetPeer) return;
  window.voipApi.sendCommand({
    cmd: 'call',
    peer_id: targetPeer,
    device: el('audioDeviceSelect').value || 'default',
    bitrate: Number(el('bitrateSelect').value) || 32000
  });
}

window.voipApi.onEvent((ev) => {
  switch (ev.event) {
    case 'ready':
      el('engineDot').classList.add('ready');
      el('platformBadge').textContent =
        `${ev.platform.toUpperCase()} · ${ev.default_backend.toUpperCase()} · Opus · RTP/SRTP`;
      appendLog('info', `C VoIP engine ready (${ev.platform}, backend=${ev.default_backend})`);
      break;

    case 'devices': {
      el('backendName').textContent = ev.backend || 'auto';
      const sel = el('audioDeviceSelect');
      sel.innerHTML = '';
      for (const d of ev.devices || []) {
        const opt = document.createElement('option');
        opt.value = d.id;
        opt.textContent = d.name;
        sel.appendChild(opt);
      }
      break;
    }

    case 'registered':
      state.registered = true;
      state.peerId = ev.peer_id;
      el('regStatusText').textContent = `Registered (${ev.peer_id})`;
      el('connectBtn').disabled = true;
      el('disconnectBtn').disabled = false;
      el('manualCallBtn').disabled = false;
      break;

    case 'pub_endpoint':
      el('pubEndpointText').textContent = `${ev.ip}:${ev.port}`;
      appendLog('info', `NAT public endpoint: ${ev.ip}:${ev.port} (local ${ev.local_ip}:${ev.local_port})`);
      break;

    case 'peers':
      renderPeers(ev.peers || []);
      break;

    case 'incoming_call':
      state.incomingFrom = ev.from;
      el('incomingFrom').textContent = ev.from;
      el('incomingEndpoint').textContent =
        `NAT Endpoint: ${ev.pub_ip}:${ev.pub_port} · X25519 + SRTP Ready`;
      el('incomingBanner').classList.remove('hidden');
      appendLog('info', `Incoming call from ${ev.from} (${ev.pub_ip}:${ev.pub_port})`);
      break;

    case 'call_state':
      setCallUI(ev.state, ev);
      break;

    case 'stats': {
      const micPct = Math.min(100, Math.round((ev.mic_rms || 0) * 300));
      const spkPct = Math.min(100, Math.round((ev.spk_rms || 0) * 300));
      el('micMeter').style.width = `${micPct}%`;
      el('spkMeter').style.width = `${spkPct}%`;
      el('statRtt').textContent = `${(ev.rtt_ms || 0).toFixed(1)} ms`;
      el('statJitter').textContent = `${(ev.jitter_ms || 0).toFixed(2)} ms`;
      el('statBitrate').textContent =
        `${(ev.tx_kbps || 0).toFixed(1)} / ${(ev.rx_kbps || 0).toFixed(1)} kbps`;
      el('statPkts').textContent =
        `${ev.tx_pkts || 0} / ${ev.rx_pkts || 0} (${ev.lost || 0})`;
      el('secRoc').textContent = `${ev.tx_roc || 0} / ${ev.rx_roc || 0}`;
      el('secAuthOk').textContent = `${ev.srtp_tx_ok || 0} TX / ${ev.srtp_rx_ok || 0} RX`;
      el('secDrops').textContent = `${ev.srtp_auth_fail || 0} / ${ev.srtp_replay_drop || 0}`;
      break;
    }

    case 'disconnected':
      state.registered = false;
      state.peerId = '';
      el('regStatusText').textContent = 'Disconnected';
      el('pubEndpointText').textContent = 'Not probed';
      el('connectBtn').disabled = false;
      el('disconnectBtn').disabled = true;
      el('manualCallBtn').disabled = true;
      setCallUI('idle');
      renderPeers([]);
      appendLog('warn', `Disconnected (${ev.reason || 'closed'})`);
      break;

    case 'log':
      appendLog(ev.level, ev.msg);
      break;
  }
});

window.voipApi.onServerStatus((st) => {
  state.localServerRunning = !!st.running;
  const btn = el('toggleServerBtn');
  if (st.running) {
    btn.textContent = 'Stop Local Server';
    btn.classList.add('active-toggle');
    appendLog('info', `Local server running (UDP :${st.udpPort}, TCP :${st.sigPort})`);
  } else {
    btn.textContent = 'Start Local Server';
    btn.classList.remove('active-toggle');
    appendLog('info', 'Local server stopped');
  }
});

el('connectBtn').addEventListener('click', () => {
  const peerId = el('peerIdInput').value.trim();
  if (!peerId) return;
  window.voipApi.sendCommand({
    cmd: 'connect',
    server: el('serverHost').value.trim() || '127.0.0.1',
    udp_port: Number(el('udpPort').value) || 10000,
    sig_port: Number(el('sigPort').value) || 10001,
    peer_id: peerId
  });
});

el('disconnectBtn').addEventListener('click', () => {
  window.voipApi.sendCommand({ cmd: 'disconnect' });
});

el('manualCallBtn').addEventListener('click', () => {
  startCall(el('manualPeerInput').value.trim());
});

el('acceptBtn').addEventListener('click', () => {
  window.voipApi.sendCommand({
    cmd: 'accept',
    peer_id: state.incomingFrom,
    device: el('audioDeviceSelect').value || 'default',
    bitrate: Number(el('bitrateSelect').value) || 32000
  });
});

el('rejectBtn').addEventListener('click', () => {
  window.voipApi.sendCommand({
    cmd: 'reject',
    peer_id: state.incomingFrom,
    reason: 'declined'
  });
  el('incomingBanner').classList.add('hidden');
});

el('hangupBtn').addEventListener('click', () => {
  window.voipApi.sendCommand({ cmd: 'hangup' });
});

el('muteBtn').addEventListener('click', () => {
  state.muted = !state.muted;
  el('muteBtn').classList.toggle('active-toggle', state.muted);
  el('muteBtn').textContent = state.muted ? 'Unmute Mic' : 'Mute Mic';
  window.voipApi.sendCommand({ cmd: 'set_mute', muted: state.muted });
});

el('deafenBtn').addEventListener('click', () => {
  state.deafened = !state.deafened;
  el('deafenBtn').classList.toggle('active-toggle', state.deafened);
  el('deafenBtn').textContent = state.deafened ? 'Undeafen' : 'Deafen';
  window.voipApi.sendCommand({ cmd: 'set_deafen', deafened: state.deafened });
});

el('bitrateSelect').addEventListener('change', () => {
  window.voipApi.sendCommand({
    cmd: 'set_bitrate',
    bitrate: Number(el('bitrateSelect').value) || 32000
  });
});

el('toggleServerBtn').addEventListener('click', async () => {
  if (state.localServerRunning) {
    await window.voipApi.stopLocalServer();
  } else {
    await window.voipApi.startLocalServer(
      Number(el('udpPort').value) || 10000,
      Number(el('sigPort').value) || 10001
    );
  }
});

el('clearLogBtn').addEventListener('click', () => {
  el('logBox').innerHTML = '';
});
