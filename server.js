'use strict';

const crypto = require('crypto');
const https = require('https');
const http = require('http');
const path = require('path');
const express = require('express');
const session = require('express-session');

const app = express();
const PORT = 3002;

const CONFIG = {
	metadataUrl: 'https://eqgpnonprodint1b2c.b2clogin.com/eqgpnonprodint1b2c.onmicrosoft.com/b2c_1a_login/v2.0/.well-known/openid-configuration',
	clientId: '2fe99693-757a-4c7a-a8b6-8ebe4968a428',
	redirectUri: 'http://localhost:3002/oidc',
	postLogoutRedirectUri: 'http://localhost:3002/oidc',
	scope: 'openid profile',
};

app.use(session({
	secret: crypto.randomBytes(32).toString('hex'),
	resave: false,
	saveUninitialized: false,
	cookie: { httpOnly: true, sameSite: 'lax' },
}));

// ── Helpers ──────────────────────────────────────────────────────────────────

function fetchJson(url) {
	return new Promise((resolve, reject) => {
		const client = url.startsWith('https') ? https : http;
		client.get(url, res => {
			let data = '';
			res.on('data', c => data += c);
			res.on('end', () => {
				try { resolve(JSON.parse(data)); } catch (e) { reject(e); }
			});
		}).on('error', reject);
	});
}

function postForm(url, params) {
	return new Promise((resolve, reject) => {
		const body = new URLSearchParams(params).toString();
		const parsed = new URL(url);
		const client = parsed.protocol === 'https:' ? https : http;
		const req = client.request({
			hostname: parsed.hostname,
			port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
			path: parsed.pathname + parsed.search,
			method: 'POST',
			headers: {
				'Content-Type': 'application/x-www-form-urlencoded',
				'Content-Length': Buffer.byteLength(body),
			},
		}, res => {
			let data = '';
			res.on('data', c => data += c);
			res.on('end', () => {
				try { resolve({ status: res.statusCode, body: JSON.parse(data) }); } catch (e) { reject(e); }
			});
		});
		req.on('error', reject);
		req.write(body);
		req.end();
	});
}

async function getMetadata(req) {
	if (!req.session.metadata) {
		req.session.metadata = await fetchJson(CONFIG.metadataUrl);
	}
	return req.session.metadata;
}

function generatePkce() {
	const verifier = crypto.randomBytes(96).toString('base64url').slice(0, 128);
	const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
	return { verifier, challenge };
}

function parseJwt(token) {
	if (!token) return null;
	const parts = token.split('.');
	if (parts.length !== 3) return null;
	try {
		const payload = Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
		return JSON.parse(payload);
	} catch (_) { return null; }
}

// ── Routes ───────────────────────────────────────────────────────────────────

// JSON data endpoint — the HTML page fetches this on load
app.get('/oidc/data', (req, res) => {
	const tokens = req.session.oidc_tokens || null;
	const idTokenClaims = tokens ? parseJwt(tokens.id_token) : null;
	res.json({
		config: CONFIG,
		authenticated: !!tokens,
		tokens: tokens ? {
			access_token: tokens.access_token,
			id_token: tokens.id_token,
			refresh_token: tokens.refresh_token || null,
			token_type: tokens.token_type,
			expires_in: tokens.expires_in,
			scope: tokens.scope,
		} : null,
		idTokenClaims,
		debug: req.session.oidc_debug || null,
	});
});

app.get('/oidc', async (req, res) => {
	const { error, error_description, code, state: returnedState } = req.query;

	if (error) {
		if (['login_required', 'interaction_required', 'consent_required'].includes(error)) {
			req.session.oidc_state = null;
			req.session.oidc_code_verifier = null;
			return res.redirect('/oidc/login');
		}
		req.session.oidc_tokens = null;
		req.session.oidc_debug = { step: 'callback-error', error, error_description };
		return res.sendFile(path.join(__dirname, 'views', 'oidc.html'));
	}

	if (code) {
		const expectedState = req.session.oidc_state;
		const codeVerifier = req.session.oidc_code_verifier;
		req.session.oidc_state = null;
		req.session.oidc_code_verifier = null;

		if (!expectedState || returnedState !== expectedState) {
			req.session.oidc_debug = { step: 'state-validation', error: 'State mismatch. Authentication aborted.' };
			return res.sendFile(path.join(__dirname, 'views', 'oidc.html'));
		}

		try {
			const metadata = await getMetadata(req);
			const result = await postForm(metadata.token_endpoint, {
				grant_type: 'authorization_code',
				client_id: CONFIG.clientId,
				code,
				redirect_uri: CONFIG.redirectUri,
				code_verifier: codeVerifier,
			});

			if (result.status !== 200) throw new Error(JSON.stringify(result.body, null, 2));
			req.session.oidc_tokens = result.body;
			req.session.oidc_debug = { step: 'token-exchange', status: 'success' };
		} catch (err) {
			req.session.oidc_debug = { step: 'token-error', error: err.message };
		}
		return res.redirect('/oidc');
	}

	res.sendFile(path.join(__dirname, 'views', 'oidc.html'));
});

// SSO entry point — accepts ?id_token_hint= from other clients
app.get('/oidc/sso', async (req, res) => {
	const idTokenHint = req.query.id_token_hint || '';
	try {
		const metadata = await getMetadata(req);
		const state = crypto.randomBytes(32).toString('base64url');
		const { verifier, challenge } = generatePkce();
		req.session.oidc_state = state;
		req.session.oidc_code_verifier = verifier;

		const params = new URLSearchParams({
			client_id: CONFIG.clientId,
			redirect_uri: CONFIG.redirectUri,
			response_type: 'code',
			scope: CONFIG.scope,
			state,
			code_challenge: challenge,
			code_challenge_method: 'S256',
			prompt: 'none',
		});
		if (idTokenHint) params.set('id_token_hint', idTokenHint);
		res.redirect(metadata.authorization_endpoint + '?' + params.toString());
	} catch (err) {
		res.redirect('/oidc?error=sso_failed&error_description=' + encodeURIComponent(err.message));
	}
});

app.get('/oidc/login', async (req, res) => {
	try {
		const metadata = await getMetadata(req);
		const state = crypto.randomBytes(32).toString('base64url');
		const { verifier, challenge } = generatePkce();
		req.session.oidc_state = state;
		req.session.oidc_code_verifier = verifier;

		const params = new URLSearchParams({
			client_id: CONFIG.clientId,
			redirect_uri: CONFIG.redirectUri,
			response_type: 'code',
			scope: CONFIG.scope,
			state,
			code_challenge: challenge,
			code_challenge_method: 'S256',
		});
		res.redirect(metadata.authorization_endpoint + '?' + params.toString());
	} catch (err) {
		res.redirect('/oidc?error=login_failed&error_description=' + encodeURIComponent(err.message));
	}
});

app.get('/oidc/logout', async (req, res) => {
	req.session.destroy();
	try {
		const metadata = await fetchJson(CONFIG.metadataUrl);
		if (metadata.end_session_endpoint) {
			const params = new URLSearchParams({ post_logout_redirect_uri: CONFIG.postLogoutRedirectUri });
			return res.redirect(metadata.end_session_endpoint + '?' + params.toString());
		}
	} catch (_) {}
	res.redirect('/oidc');
});

app.post('/oidc/clear', (req, res) => {
	req.session.oidc_tokens = null;
	req.session.oidc_debug = null;
	res.redirect('/oidc');
});

// SSO redirect to Taina-App — passes id_token_hint for silent login
app.get('/oidc/go/taina-app', (req, res) => {
	const dest = 'https://eq-taxform-test-online-api.taina.tech/signin-oidc';
	const tokens = req.session.oidc_tokens;
	const url = new URL(dest);
	if (tokens && tokens.id_token) url.searchParams.set('id_token_hint', tokens.id_token);
	res.redirect(url.toString());
});

app.get('/', (req, res) => res.redirect('/oidc'));

app.listen(PORT, () => {
	console.log(`Dealtrax running at http://localhost:${PORT}/oidc`);
});
