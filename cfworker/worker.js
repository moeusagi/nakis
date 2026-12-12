import { connect } from "cloudflare:sockets";

const CFG = { chunk: 64 * 1024, dnPack: 32 * 1024, dnTail: 512, dnQr: 4, upPack: 20 * 1024, maxED: 8 * 1024, concur: 4 };
let KEY, KEY_ID;
const TEXT = new TextEncoder();
const MAGIC = "nudp.nakis.arpa";
const PROOF = 56;
const MAX = 16384;
const WIN = 262144;
const EMPTY = new Uint8Array(0);

const hex = s => {
	const x = String(s || "").replace(/-/g, "");
	if (!/^[0-9a-f]{32}$/i.test(x)) throw new Error("uuid");
	return Uint8Array.from(x.match(/../g).map(v => parseInt(v, 16)));
};
const cat = (...a) => {
	let n = 0;
	for (const p of a) n += p.length;
	const o = new Uint8Array(n);
	let x = 0;
	for (const p of a) { o.set(p, x); x += p.length; }
	return o;
};
const toHex = b => { let s = ""; for (const v of b) s += v.toString(16).padStart(2, "0"); return s; };
const u16 = (b, o) => (b[o] << 8) | b[o + 1];
const u32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const early = s => {
	if (!s || s.length > CFG.maxED * 4 / 3 + 4) return null;
	try {
		const t = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
		const b = new Uint8Array(t.length);
		for (let i = 0; i < t.length; i++) b[i] = t.charCodeAt(i);
		return b;
	} catch { return null; }
};
const keyOf = async u => {
	if (KEY_ID !== u) {
		KEY_ID = u;
		KEY = crypto.subtle.importKey("raw", hex(u), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
	}
	return KEY;
};
const bytesOf = async d => d instanceof ArrayBuffer ? new Uint8Array(d) : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength) : d && typeof d.arrayBuffer === "function" ? new Uint8Array(await d.arrayBuffer()) : null;

const parseAddr = p => {
	if (p.length < 2) return null;
	const kind = p[0], at = p[1];
	let o = 2, host;
	if (at === 1) {
		if (p.length < 6) return null;
		host = p[o] + "." + p[o + 1] + "." + p[o + 2] + "." + p[o + 3];
		o += 4;
	} else if (at === 3) {
		if (p.length < o + 1) return null;
		const n = p[o++];
		if (p.length < o + n) return null;
		host = new TextDecoder().decode(p.slice(o, o + n));
		o += n;
	} else if (at === 4) {
		if (p.length < o + 16) return null;
		const v = [];
		for (let i = 0; i < 16; i += 2) v.push(((p[o + i] << 8) | p[o + i + 1]).toString(16));
		host = v.join(":");
		o += 16;
	} else return null;
	if (p.length < o + 2) return null;
	return { kind, host, port: u16(p, o) };
};

class Grain {
	constructor(cap, copy = false) {
		this.cap = cap;
		this.copy = copy;
		this.items = [];
		this.bytes = 0;
	}
	get empty() { return this.bytes === 0; }
	get size() { return this.bytes; }
	clear() { this.items = []; this.bytes = 0; }
	push(x) {
		if (!x?.byteLength) return;
		this.items.push(x);
		this.bytes += x.byteLength;
	}
	take() {
		if (!this.items.length) return null;
		const first = this.items[0];
		let n = first.byteLength, j = 1;
		while (j < this.items.length && n + this.items[j].byteLength <= this.cap) n += this.items[j++].byteLength;
		this.bytes -= n;
		if (j === 1) {
			this.items.shift();
			return this.copy ? first.slice() : first;
		}
		const out = new Uint8Array(n);
		let o = 0;
		for (let i = 0; i < j; i++) {
			const x = this.items.shift();
			out.set(x, o);
			o += x.byteLength;
		}
		return out;
	}
}

class Gate {
	constructor(send) {
		this.send = send;
		this.g = new Grain(CFG.dnPack, true);
		this.timer = 0;
		this.gen = 0;
		this.seen = 0;
		this.rounds = 0;
	}
	push(u) {
		let o = 0, n = u?.byteLength || 0;
		if (!n) return;
		while (o < n) {
			let room = CFG.dnPack - this.g.size;
			if (room <= 0) { this.flush(); continue; }
			const m = Math.min(room, n - o);
			this.g.push(u.subarray(o, o + m));
			o += m;
			this.gen++;
			if (this.g.size >= CFG.dnPack - CFG.dnTail) this.flush();
			else this.wait();
		}
	}
	wait() {
		if (this.timer) return;
		this.timer = setTimeout(() => {
			this.timer = 0;
			const low = Math.max(4096, CFG.dnTail * 12);
			if (this.rounds < CFG.dnQr && (this.gen !== this.seen || this.g.size < low)) {
				this.rounds++;
				this.seen = this.gen;
				return this.wait();
			}
			this.flush();
		}, 1);
	}
	flush() {
		if (this.timer) { clearTimeout(this.timer); this.timer = 0; }
		this.rounds = 0;
		for (;;) {
			const b = this.g.take();
			if (!b) break;
			this.send(b);
		}
	}
}

const dial = (f, h, p) => f?.connect ? f.connect({ hostname: h, port: p }) : connect({ hostname: h, port: p });
const sprout = (f, h, p, s = dial(f, h, p)) => s.opened.then(() => s);
const raceSprout = (f, h, p) => {
	if (!f?.connect && !connect) return Promise.reject(new Error("connect"));
	if (CFG.concur <= 1) return sprout(f, h, p);
	const ts = Array(CFG.concur).fill().map(() => sprout(f, h, p));
	return Promise.any(ts).then(w => { ts.forEach(t => t.then(s => s !== w && s.close(), () => {})); return w; });
};

class Nakis {
	constructor(ws, env, fetcher, ed) {
		this.ws = ws;
		this.fetcher = fetcher;
		this.id = hex(env.UUID);
		this.keyP = keyOf(env.UUID);
		this.key = null;
		this.dn = new Gate(b => { try { ws.send(b); } catch { this.stop(); } });
		this.up = new Grain(CFG.upPack);
		this.upBusy = false;
		this.buf = EMPTY;
		this.ready = false;
		this.closed = false;
		this.streams = new Map();
		this.seen = new Map();
		this.sweep = 0;
		if (ed?.length) { this.up.push(ed); Promise.resolve().then(() => this.drain()); }
	}

	onMessage(data) {
		if (this.closed) return;
		bytesOf(data).then(b => {
			if (!b) { this.stop(); return; }
			this.up.push(b);
			this.drain();
		}).catch(() => this.stop());
	}

	async drain() {
		if (this.upBusy || this.closed) return;
		this.upBusy = true;
		try {
			for (;;) {
				if (this.closed) break;
				const d = this.up.take();
				if (!d) break;
				await this.ingest(d);
			}
		} catch {
			this.stop();
		} finally {
			this.upBusy = false;
			if (!this.closed && !this.up.empty) this.drain();
		}
	}

	async ingest(d) {
		this.buf = cat(this.buf, d);
		if (!this.ready && !await this.auth()) return;
		this.mux();
	}

	async auth() {
		for (;;) {
			if (this.buf.length < 2) return false;
			if (this.buf[0] === 0xff) {
				if (this.buf.length < 4) return false;
				const n = u16(this.buf, 2);
				if (this.buf.length < 4 + n) return false;
				this.buf = this.buf.slice(4 + n);
				continue;
			}
			const n = u16(this.buf, 0);
			if (n === 0) throw new Error("nap");
			if (this.buf.length < 2 + n) return false;
			const body = this.buf.slice(2, 2 + n);
			this.buf = this.buf.slice(2 + n);
			if (body.length < PROOF) throw new Error("proof");
			if (!await this.verify(body.slice(0, PROOF))) throw new Error("proof");
			const used = this.hello(body);
			this.ready = true;
			this.buf = cat(body.slice(used), this.buf);
			this.sendNakis(Uint8Array.of(0));
			return true;
		}
	}

	async verify(msg) {
		if (!this.key) this.key = await this.keyP;
		const stamp = msg.slice(0, 8), nonce = msg.slice(8, 24), sig = msg.slice(24);
		const ok = await crypto.subtle.verify({ name: "HMAC" }, this.key, sig, cat(TEXT.encode("nakis/auth/v1"), stamp, nonce));
		if (!ok) return false;
		const at = Number(new DataView(stamp.buffer, stamp.byteOffset, 8).getBigUint64(0)) / 1e6;
		if (Math.abs(Date.now() - at) > 30000) return false;
		const now = Date.now(), k = toHex(nonce);
		if (now > this.sweep) {
			for (const [x, t] of this.seen) if (now - t > 65000) this.seen.delete(x);
			this.sweep = now + 10000;
		}
		if (this.seen.has(k)) return false;
		this.seen.set(k, now);
		return true;
	}

	hello(body) {
		let o = PROOF;
		if (body.length < o + 3) throw new Error("hello");
		const ver = body[o++], cmd = body[o++], idn = body[o++];
		if (ver !== 1 || cmd !== 1) throw new Error("hello");
		o += idn;
		if (body.length < o + 1) throw new Error("hello");
		const hn = body[o++];
		if (hn === 0 || body.length < o + hn + 2) throw new Error("hello");
		const host = new TextDecoder().decode(body.slice(o, o + hn));
		o += hn;
		const port = u16(body, o);
		o += 2;
		if (host !== MAGIC || port !== 0) throw new Error("magic");
		return o;
	}

	sendNakis(body) {
		const out = new Uint8Array(2 + body.length);
		new DataView(out.buffer).setUint16(0, body.length);
		out.set(body, 2);
		this.dn.send(out);
		this.dn.flush();
	}

	sendFrame(type, id, data) {
		if (this.closed) return;
		if (data.length > MAX) data = data.slice(0, MAX);
		const out = new Uint8Array(7 + data.length);
		const dv = new DataView(out.buffer);
		out[0] = type;
		dv.setUint32(1, id);
		dv.setUint16(5, data.length);
		out.set(data, 7);
		this.dn.send(out);
		if (type !== 0) this.dn.flush();
	}

	mux() {
		while (this.buf.length >= 7) {
			const type = this.buf[0], id = u32(this.buf, 1), n = u16(this.buf, 5);
			if (n > MAX) { this.stop(); return; }
			if (this.buf.length < 7 + n) return;
			const data = this.buf.slice(7, 7 + n);
			this.buf = this.buf.slice(7 + n);
			this.frame(type, id, data);
		}
	}

	frame(type, id, data) {
		switch (type) {
		case 0: this.data(id, data); break;
		case 1: this.open(id, data); break;
		case 2: this.fin(id); break;
		case 3: this.reset(id); break;
		case 4: this.window(id, u32(data, 0)); break;
		case 5: this.sendFrame(3, id, EMPTY); this.reset(id); break;
		case 6: this.sendFrame(7, id, data); break;
		}
	}

	async open(id, data) {
		if (this.streams.has(id) || this.streams.size >= 256) { this.sendFrame(3, id, EMPTY); return; }
		const a = parseAddr(data);
		if (!a || a.kind !== 0) { this.sendFrame(3, id, EMPTY); return; }
		const st = { id, sock: null, writer: null, reader: null, credit: WIN, wait: [], unacked: 0, up: new Grain(CFG.upPack), upBusy: false, fin: false, wfin: false, tfin: false, closed: false };
		this.streams.set(id, st);
		let sock;
		try {
			sock = await raceSprout(this.fetcher, a.host, a.port);
		} catch {
			this.reset(id);
			return;
		}
		if (st.closed) { try { sock.close(); } catch {} return; }
		st.sock = sock;
		st.writer = sock.writable.getWriter();
		st.reader = sock.readable.getReader({ mode: "byob" });
		this.pump(st);
		if (!st.up.empty || st.fin) this.pumpUp(st);
	}

	async pump(st) {
		let buf = new ArrayBuffer(CFG.chunk);
		try {
			for (;;) {
				const { value, done } = await st.reader.read(new Uint8Array(buf));
				if (done || st.closed) break;
				if (value?.byteLength) await this.streamData(st, value);
				buf = new ArrayBuffer(CFG.chunk);
			}
		} catch {
		}
		if (!st.closed && !st.tfin) {
			st.tfin = true;
			this.sendFrame(2, st.id, EMPTY);
			this.maybeClose(st);
		}
	}

	async streamData(st, data) {
		let o = 0;
		while (o < data.length && !st.closed) {
			while (st.credit <= 0 && !st.closed) await new Promise(r => st.wait.push(r));
			if (st.closed) return;
			const n = Math.min(MAX, st.credit, data.length - o);
			this.sendFrame(0, st.id, data.slice(o, o + n));
			st.credit -= n;
			o += n;
		}
	}

	data(id, data) {
		const st = this.streams.get(id);
		if (!st || st.closed || st.fin) return;
		st.unacked += data.length;
		if (st.unacked >= 65536) {
			const b = new Uint8Array(4);
			new DataView(b.buffer).setUint32(0, st.unacked);
			this.sendFrame(4, id, b);
			st.unacked = 0;
		}
		st.up.push(data);
		if (st.writer) this.pumpUp(st);
	}

	async pumpUp(st) {
		if (st.upBusy || st.closed || !st.writer) return;
		st.upBusy = true;
		try {
			for (;;) {
				const d = st.up.take();
				if (!d) break;
				await st.writer.write(d);
			}
		} catch {
			this.reset(st.id);
			return;
		} finally {
			st.upBusy = false;
			if (st.up.empty && st.fin && !st.wfin) {
				st.wfin = true;
				st.writer.close().catch(() => {});
				this.maybeClose(st);
			} else if (!st.closed && !st.up.empty) this.pumpUp(st);
		}
	}

	fin(id) {
		const st = this.streams.get(id);
		if (!st || st.fin) return;
		st.fin = true;
		this.pumpUp(st);
	}

	window(id, n) {
		const st = this.streams.get(id);
		if (!st) return;
		st.credit += n;
		const w = st.wait;
		st.wait = [];
		for (const r of w) r();
	}

	reset(id) {
		const st = this.streams.get(id);
		if (!st || st.closed) return;
		st.closed = true;
		this.streams.delete(id);
		try { st.writer?.abort(); } catch {}
		try { st.reader?.cancel(); } catch {}
		try { st.sock.close(); } catch {}
		const w = st.wait;
		st.wait = [];
		for (const r of w) r();
	}

	maybeClose(st) {
		if (st.closed || !st.wfin || !st.tfin) return;
		st.closed = true;
		this.streams.delete(st.id);
		try { st.sock.close(); } catch {}
	}

	stop() {
		if (this.closed) return;
		this.closed = true;
		this.up.clear();
		for (const id of [...this.streams.keys()]) this.reset(id);
		try { this.dn.flush(); } catch {}
		try { this.ws.close(); } catch {}
	}
}

export default {
	async fetch(req, env) {
		const u = new URL(req.url);
		if (u.pathname !== (env.WS_PATH || "/nakis")) return new Response("not found", { status: 404 });
		if ((req.headers.get("Upgrade") || "").toLowerCase() !== "websocket") return new Response("upgrade", { status: 426 });
		if (!env.UUID) return new Response("uuid", { status: 500 });
		const pair = new WebSocketPair();
		const [client, server] = Object.values(pair);
		server.accept({ allowHalfOpen: true });
		server.binaryType = "arraybuffer";
		let n;
		try { n = new Nakis(server, env, req.fetcher, early(req.headers.get("sec-websocket-protocol"))); } catch { return new Response("uuid", { status: 500 }); }
		server.addEventListener("message", e => n.onMessage(e.data));
		server.addEventListener("close", () => n.stop());
		server.addEventListener("error", () => n.stop());
		return new Response(null, { status: 101, webSocket: client, headers: { "Sec-WebSocket-Extensions": "" } });
	},
};
