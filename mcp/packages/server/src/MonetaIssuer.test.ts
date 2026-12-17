import assert from "node:assert/strict";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import test, { after, before } from "node:test";
import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import type { Logger } from "pino";
import { CognitoClient } from "./moneta/cognito";
import { loadMonetaAuthConfig, monetaAuthEnabled, type MonetaAuthConfig } from "./moneta/config";

const ENV_KEYS = [
    "OIDC_ISSUER_URL",
    "COGNITO_USER_POOL_ID",
    "COGNITO_AWS_REGION",
    "AWS_REGION",
    "OIDC_CLIENT_ID",
    "OIDC_CLIENT_SECRET",
    "MCP_BASE_URL",
    "MCP_JWT_SIGNING_KEY",
    "MCP_OAUTH_STORAGE_URL",
];

function withEnv(env: Record<string, string>, fn: () => void): void {
    const saved = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
    for (const k of ENV_KEYS) delete process.env[k];
    Object.assign(process.env, env);
    try {
        fn();
    } finally {
        for (const k of ENV_KEYS) {
            if (saved[k] === undefined) delete process.env[k];
            else process.env[k] = saved[k];
        }
    }
}

const ISSUER_ENV = {
    OIDC_ISSUER_URL: "https://auth.foss.sandbox.example/",
    OIDC_CLIENT_ID: "fd-1234",
    MCP_BASE_URL: "https://design-mcp.acme.example",
    MCP_JWT_SIGNING_KEY: "k".repeat(48),
};

test("OIDC_ISSUER_URL alone enables issuer mode against that issuer", () => {
    withEnv(ISSUER_ENV, () => {
        assert.equal(monetaAuthEnabled(), true);
        const config = loadMonetaAuthConfig();
        assert.equal(config.mode, "issuer");
        assert.equal(config.issuer, "https://auth.foss.sandbox.example");
        assert.equal(config.userPoolId, "");
        assert.equal(config.region, "");
        assert.equal(config.clientSecret, undefined);
        assert.equal(config.encryptionSecret, ISSUER_ENV.MCP_JWT_SIGNING_KEY);
        assert.equal(config.callbackUrl, "https://design-mcp.acme.example/auth/callback");
    });
});

test("issuer mode refuses a user pool beside it", () => {
    withEnv({ ...ISSUER_ENV, COGNITO_USER_POOL_ID: "ap-southeast-1_x", COGNITO_AWS_REGION: "ap-southeast-1" }, () =>
        assert.throws(() => loadMonetaAuthConfig(), /both set/)
    );
});

test("issuer mode refuses a non-https issuer", () => {
    withEnv({ ...ISSUER_ENV, OIDC_ISSUER_URL: "http://auth.example" }, () =>
        assert.throws(() => loadMonetaAuthConfig(), /https/)
    );
});

test("issuer mode refuses a client secret: the client is public", () => {
    withEnv({ ...ISSUER_ENV, OIDC_CLIENT_SECRET: "s" }, () =>
        assert.throws(() => loadMonetaAuthConfig(), /OIDC_CLIENT_SECRET/)
    );
});

test("issuer mode requires MCP_JWT_SIGNING_KEY and names what is missing", () => {
    const { MCP_JWT_SIGNING_KEY: _unused, ...rest } = ISSUER_ENV;
    withEnv(rest, () => assert.throws(() => loadMonetaAuthConfig(), /MCP_JWT_SIGNING_KEY/));
    withEnv({ ...ISSUER_ENV, OIDC_CLIENT_ID: "" }, () => assert.throws(() => loadMonetaAuthConfig(), /OIDC_CLIENT_ID/));
});

test("Cognito mode is unchanged", () => {
    withEnv(
        {
            COGNITO_USER_POOL_ID: "ap-southeast-1_pool",
            COGNITO_AWS_REGION: "ap-southeast-1",
            OIDC_CLIENT_ID: "client",
            MCP_BASE_URL: "https://design-mcp.acme.example",
        },
        () => {
            const config = loadMonetaAuthConfig();
            assert.equal(config.mode, "cognito");
            assert.equal(config.issuer, "https://cognito-idp.ap-southeast-1.amazonaws.com/ap-southeast-1_pool");
        }
    );
    withEnv({}, () => assert.equal(monetaAuthEnabled(), false));
});

// --- the verifier and the token call, against a local issuer ---

const silent = { info: () => {}, warn: () => {}, error: () => {}, debug: () => {} } as unknown as Logger;
let server: http.Server;
let issuer: string;
let privateKey: CryptoKey;
let publicJwk: JWK;
let lastTokenRequest: { authorization?: string; body: string } | undefined;

before(async () => {
    const pair = await generateKeyPair("RS256");
    privateKey = pair.privateKey as CryptoKey;
    publicJwk = { ...(await exportJWK(pair.publicKey)), kid: "k1", alg: "RS256", use: "sig" };
    server = http.createServer((req, res) => {
        if (req.url === "/.well-known/openid-configuration") {
            res.setHeader("content-type", "application/json");
            res.end(
                JSON.stringify({
                    issuer,
                    authorization_endpoint: `${issuer}/authorize`,
                    token_endpoint: `${issuer}/token`,
                    jwks_uri: `${issuer}/jwks`,
                })
            );
        } else if (req.url === "/jwks") {
            res.setHeader("content-type", "application/json");
            res.end(JSON.stringify({ keys: [publicJwk] }));
        } else if (req.url === "/token") {
            let body = "";
            req.on("data", (chunk) => (body += chunk));
            req.on("end", () => {
                lastTokenRequest = { authorization: req.headers.authorization, body };
                res.setHeader("content-type", "application/json");
                res.end(JSON.stringify({ access_token: "a", token_type: "Bearer" }));
            });
        } else {
            res.statusCode = 404;
            res.end();
        }
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(() => server.close());

function issuerConfig(): MonetaAuthConfig {
    return {
        mode: "issuer",
        userPoolId: "",
        region: "",
        clientId: "fd-1234",
        clientSecret: undefined,
        issuer,
        baseUrl: "https://design-mcp.acme.example",
        callbackUrl: "https://design-mcp.acme.example/auth/callback",
        allowedOrigins: ["*"],
        allowedClientRedirectUris: null,
        storageUrl: undefined,
        encryptionSecret: "k".repeat(48),
        upstreamAuthUrl: undefined,
        upstreamTokenUrl: undefined,
        isProduction: false,
    };
}

function token(claims: Record<string, unknown>, opts: { iss?: string; aud?: string } = {}): Promise<string> {
    return new SignJWT({ token_use: "access", "cognito:username": "askii-user-1", ...claims })
        .setProtectedHeader({ alg: "RS256", kid: "k1" })
        .setIssuer(opts.iss ?? issuer)
        .setAudience(opts.aud ?? "fd-1234")
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey);
}

test("issuer mode accepts the broker's access token and maps cognito:username to username", async () => {
    const payload = await new CognitoClient(issuerConfig(), silent).verifyAccessToken(await token({}));
    assert.equal(payload.username, "askii-user-1");
    assert.equal(payload.aud, "fd-1234");
});

test("issuer mode refuses a token for another client", async () => {
    const client = new CognitoClient(issuerConfig(), silent);
    await assert.rejects(client.verifyAccessToken(await token({}, { aud: "fd-other" })));
});

test("issuer mode refuses a token from another issuer", async () => {
    const client = new CognitoClient(issuerConfig(), silent);
    await assert.rejects(client.verifyAccessToken(await token({}, { iss: "https://evil.example" })));
});

test("issuer mode refuses an id token", async () => {
    const client = new CognitoClient(issuerConfig(), silent);
    await assert.rejects(client.verifyAccessToken(await token({ token_use: "id" })), /token_use=id/);
});

test("issuer mode redeems codes as a public client: no Authorization header, no secret", async () => {
    await new CognitoClient(issuerConfig(), silent).exchangeCode("the-code", "the-verifier");
    assert.ok(lastTokenRequest);
    assert.equal(lastTokenRequest.authorization, undefined);
    const body = new URLSearchParams(lastTokenRequest.body);
    assert.equal(body.get("client_id"), "fd-1234");
    assert.equal(body.get("code_verifier"), "the-verifier");
    assert.equal(body.get("client_secret"), null);
});
