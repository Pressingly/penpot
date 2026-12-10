import assert from "node:assert/strict";
import test from "node:test";
import type { Logger } from "pino";
import type { OAuthClientInformationFull } from "@modelcontextprotocol/sdk/shared/auth.js";
import { loadMonetaAuthConfig } from "./moneta/config";
import { MonetaClientsStore } from "./moneta/provider";
import {
    compileRedirectAllowList,
    globMatch,
    matchesRedirectPattern,
    parseRedirectPattern,
    redirectUriAllowed,
    type RedirectPattern,
} from "./moneta/redirect-uri";
import { MemoryStore } from "./moneta/storage";

function allowList(...entries: string[]): RedirectPattern[] {
    const { patterns, rejected } = compileRedirectAllowList(entries);
    assert.deepEqual(rejected, []);
    return patterns;
}

function assertAllowed(entries: string[], uris: string[]): void {
    const patterns = allowList(...entries);
    for (const uri of uris) {
        assert.equal(redirectUriAllowed(uri, patterns), true, `${uri} should match ${entries.join(",")}`);
    }
}

function assertRefused(entries: string[], uris: string[]): void {
    const patterns = allowList(...entries);
    for (const uri of uris) {
        assert.equal(redirectUriAllowed(uri, patterns), false, `${uri} should not match ${entries.join(",")}`);
    }
}

function assertInvalid(entry: string): void {
    const parsed = parseRedirectPattern(entry);
    assert.equal(parsed.ok, false, `${entry} should be an invalid entry`);
}

test("a host wildcard matches exactly one DNS label", () => {
    assertAllowed(["https://*.example.com/cb"], ["https://a.example.com/cb", "https://APP-1.Example.COM/cb"]);
    assertRefused(
        ["https://*.example.com/cb"],
        ["https://a.b.example.com/cb", "https://deep.a.b.example.com/cb", "https://xn--.a.example.com/cb"]
    );
});

test("a host wildcard never matches the apex domain", () => {
    assertRefused(["https://*.example.com/cb"], ["https://example.com/cb", "https://.example.com/cb"]);
});

test("the apex matches when it is listed explicitly", () => {
    assertAllowed(["https://*.example.com/cb", "https://example.com/cb"], ["https://example.com/cb"]);
});

test("a host wildcard rejects suffix and partial-label tricks", () => {
    assertRefused(
        ["https://*.example.com/cb"],
        [
            "https://evil-example.com/cb",
            "https://a.evil-example.com/cb",
            "https://example.com.evil.com/cb",
            "https://a.example.com.evil.com/cb",
            "https://a.example.com./cb",
            "https://aexample.com/cb",
            "https://a.example.co/cb",
        ]
    );
});

test("a host wildcard requires the scheme to match", () => {
    assertRefused(["https://*.example.com/cb"], ["http://a.example.com/cb", "wss://a.example.com/cb"]);
});

test("a host wildcard requires the port to match", () => {
    assertAllowed(["https://*.example.com/cb"], ["https://a.example.com:443/cb"]);
    assertRefused(["https://*.example.com/cb"], ["https://a.example.com:8443/cb"]);
    assertAllowed(["https://*.example.com:8443/cb"], ["https://a.example.com:8443/cb"]);
    assertRefused(["https://*.example.com:8443/cb"], ["https://a.example.com/cb", "https://a.example.com:9443/cb"]);
});

test("a host wildcard never gets the loopback any-port shortcut", () => {
    assertRefused(["http://*.localhost.test/cb"], ["http://a.localhost.test:3000/cb"]);
});

test("a host wildcard still applies the path pattern", () => {
    assertAllowed(["https://*.example.com/auth/*"], ["https://a.example.com/auth/callback"]);
    assertRefused(["https://*.example.com/cb"], ["https://a.example.com/other", "https://a.example.com/cb/extra"]);
});

test("a host wildcard over a numeric suffix is an invalid entry", () => {
    assertInvalid("https://*.0.0.1/cb");
});

test("a one-label host pattern never matches an IP address, even unvalidated", () => {
    const pattern: RedirectPattern = {
        scheme: "http",
        host: { kind: "oneLabel", suffix: "0.0.1" },
        port: null,
        path: "",
    };
    assert.equal(matchesRedirectPattern("http://127.0.0.1/cb", pattern), false);
});

test("a host wildcard works for custom schemes", () => {
    assertAllowed(["cursor://*.cursor-retrieval.app/*"], ["cursor://anysphere.cursor-retrieval.app/callback"]);
    assertRefused(
        ["cursor://*.cursor-retrieval.app/*"],
        [
            "cursor://a.b.cursor-retrieval.app/callback",
            "cursor://a%2eb.cursor-retrieval.app/callback",
            "cursor://a.cursor-retrieval.app:80/callback",
        ]
    );
});

test("custom and websocket schemes compare ports exactly", () => {
    assertAllowed(["wss://h.example.com/cb"], ["wss://h.example.com/cb", "wss://h.example.com:443/cb"]);
    assertRefused(["wss://h.example.com/cb"], ["wss://h.example.com:80/cb"]);
    assertAllowed(["wss://h.example.com:443/cb"], ["wss://h.example.com/cb"]);
    assertAllowed(["claude://claude.ai/mcp-auth-callback/sdk"], ["claude://claude.ai/mcp-auth-callback/sdk"]);
    assertRefused(["claude://claude.ai/mcp-auth-callback/sdk"], ["claude://claude.ai:80/mcp-auth-callback/sdk"]);
    assertAllowed(["cursor://anysphere.app:7000/cb"], ["cursor://anysphere.app:7000/cb"]);
    assertRefused(["cursor://anysphere.app:7000/cb"], ["cursor://anysphere.app/cb"]);
});

test("wildcards that are not a whole leftmost label are invalid entries", () => {
    for (const entry of [
        "https://*",
        "https://*/cb",
        "cursor://*",
        "vscode://*",
        "http://*:*/*",
        "https://*.com/cb",
        "https://*.*.example.com/cb",
        "https://a.*.example.com/cb",
        "https://app-*.example.com/cb",
        "https://*app.example.com/cb",
        "https://example.*/cb",
        "https://claude.ai*",
        "https://*.example.com./cb",
        "https://*..example.com/cb",
        "http://[*::1]/cb",
    ]) {
        assertInvalid(entry);
    }
});

test("malformed entries are invalid", () => {
    for (const entry of [
        "",
        "claude.ai/cb",
        "https://",
        "https:///cb",
        "https://user@claude.ai/cb",
        "https://claude.ai/cb?next=x",
        "https://claude.ai/cb#frag",
        "https://claude.ai:abc/cb",
        "https://claude.ai:/cb",
        "http://localhost:3*/cb",
        "http://[::1/cb",
        "http://[::1]x/cb",
        "https://claude.ai:0443/cb",
        "https://claude.ai:99999/cb",
        "https://claude.ai:65536/cb",
    ]) {
        assertInvalid(entry);
    }
});

test("entries that URL parsing would never reproduce are invalid", () => {
    for (const entry of [
        "https://bücher.de/cb",
        "https://*.bücher.de/cb",
        "http://127.1:*/*",
        "http://0x7f.0.0.1/cb",
        "https://clau de.ai/cb",
        "https://claude.ai/ cb",
        "https://claude.ai/a/../cb",
        "http://::1/cb",
        "http://[0:0::1]:*/*",
    ]) {
        assertInvalid(entry);
    }
});

test("invalid entries are dropped, never widened", () => {
    const { patterns, rejected } = compileRedirectAllowList(["https://*", "https://claude.ai/cb", "cursor://*"]);
    assert.deepEqual(
        rejected.map(({ entry }) => entry),
        ["https://*", "cursor://*"]
    );
    assert.equal(redirectUriAllowed("https://claude.ai/cb", patterns), true);
    assert.equal(redirectUriAllowed("https://evil.com/cb", patterns), false);
    assert.equal(redirectUriAllowed("cursor://anything/cb", patterns), false);
});

test("an allow-list with no valid entry allows nothing", () => {
    const { patterns } = compileRedirectAllowList(["https://*", "cursor://*"]);
    assert.deepEqual(patterns, []);
    assert.equal(redirectUriAllowed("https://claude.ai/api/mcp/auth_callback", patterns), false);
    assert.equal(redirectUriAllowed("http://localhost:3000/cb", []), false);
});

test("only an unset allow-list allows everything", () => {
    assert.equal(redirectUriAllowed("https://evil.com/cb", null), true);
});

test("exact hosts compare whole hostnames", () => {
    assertAllowed(["https://claude.ai/api/mcp/auth_callback"], ["https://claude.ai/api/mcp/auth_callback"]);
    assertRefused(
        ["https://claude.ai/api/mcp/auth_callback"],
        [
            "https://evil-claude.ai/api/mcp/auth_callback",
            "https://claude.ai.evil.com/api/mcp/auth_callback",
            "https://a.claude.ai/api/mcp/auth_callback",
            "http://claude.ai/api/mcp/auth_callback",
            "https://claude.ai:8443/api/mcp/auth_callback",
            "https://claude.ai/api/mcp/auth_callback/x",
        ]
    );
});

test("loopback entries keep their any-port behaviour", () => {
    assertAllowed(
        ["http://localhost:*/*", "http://127.0.0.1:*/*", "http://[::1]:*/*"],
        ["http://localhost:3000/callback", "http://127.0.0.1:61234/oauth/callback", "http://[::1]:8080/cb"]
    );
    assertAllowed(["http://localhost:*"], ["http://localhost:1234/any/path"]);
    assertAllowed(["http://localhost/cb"], ["http://localhost:5000/cb"]);
    assertRefused(["http://localhost:*/*"], ["https://localhost:3000/cb", "http://localhost.evil.com:3000/cb"]);
});

test("userinfo and fragments in candidate URIs never match", () => {
    assertRefused(
        ["http://localhost:*/*", "https://claude.ai/api/mcp/auth_callback", "https://*.example.com/cb"],
        [
            "http://localhost@evil.com/cb",
            "http://user:pass@localhost:3000/cb",
            "https://claude.ai/api/mcp/auth_callback#x",
            "https://claude.ai/api/mcp/auth_callback#",
            "https://a.example.com/cb#frag",
            "https://user@a.example.com/cb",
        ]
    );
});

test("a canonical punycode host entry matches its IDN candidates", () => {
    assertAllowed(["https://xn--bcher-kva.de/cb"], ["https://bücher.de/cb", "https://xn--bcher-kva.de/cb"]);
});

test("a query on a candidate does not change the decision", () => {
    assertAllowed(["https://claude.ai/api/mcp/auth_callback"], ["https://claude.ai/api/mcp/auth_callback?x=1"]);
    assertRefused(["https://*.example.com/cb"], ["https://a.b.example.com/cb?x=a.example.com"]);
});

test("unparseable candidate URIs never match", () => {
    assertRefused(
        ["https://*.example.com/cb", "http://localhost:*/*"],
        ["not a url", "", "https://", "localhost:3000"]
    );
});

test("globMatch spans path separators and stays literal otherwise", () => {
    assert.equal(globMatch("/auth/a/b", "/auth/*"), true);
    assert.equal(globMatch("/cb", "/cb"), true);
    assert.equal(globMatch("/cbx", "/cb"), false);
    assert.equal(globMatch("/a?c", "/a?c"), true);
    assert.equal(globMatch("/abc", "/a?c"), false);
    assert.equal(globMatch("/x/y/end", "/*/*/end"), true);
    assert.equal(globMatch("/x/y/nope", "/*/*/end"), false);
    assert.equal(globMatch("/" + "a/".repeat(20_000) + "x", "/*a*a*a*a*b"), false);
});

const CONFIGURED_ALLOW_LISTS: Record<string, string[]> = {
    "foss-server-bundle docker-compose default": [
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
        "claude://claude.ai/mcp-auth-callback/sdk",
        "http://localhost:*/*",
        "http://127.0.0.1:*/*",
        "http://[::1]:*/*",
    ],
    "askii common.yml": [
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
        "claude://claude.ai/mcp-auth-callback/sdk",
        "http://localhost:*/*",
        "http://127.0.0.1:*/*",
        "http://[::1]:*/*",
        "https://askii-mall-mcpo.askii.ai/oauth/callback",
        "https://askii.ai/oauth/callback",
    ],
    "GKE foss-tenant penpot-mcp chart values": [
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
        "claude://claude.ai/mcp-auth-callback/sdk",
        "http://localhost:*/*",
        "http://127.0.0.1:*/*",
        "http://[::1]:*/*",
        "https://askii.ai/oauth/callback",
    ],
    "GKE prod penpot-mcp manifest": [
        "https://claude.ai/*",
        "https://claude.com/*",
        "http://localhost:*",
        "http://127.0.0.1:*",
        "https://askii.ai/*",
        "https://askii-mall-developer.askii.ai/*",
        "https://askii-mall-mcpo.askii.ai/*",
    ],
};

const COMMON_REDIRECT_SHAPES = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
    "http://localhost:6274/oauth/callback",
    "http://127.0.0.1:33418/callback",
];

const EXPECTED_REDIRECT_SHAPES: Record<string, string[]> = {
    "foss-server-bundle docker-compose default": [
        ...COMMON_REDIRECT_SHAPES,
        "claude://claude.ai/mcp-auth-callback/sdk",
        "http://[::1]:8080/callback",
    ],
    "askii common.yml": [
        ...COMMON_REDIRECT_SHAPES,
        "claude://claude.ai/mcp-auth-callback/sdk",
        "http://[::1]:8080/callback",
        "https://askii-mall-mcpo.askii.ai/oauth/callback",
        "https://askii.ai/oauth/callback",
    ],
    "GKE foss-tenant penpot-mcp chart values": [
        ...COMMON_REDIRECT_SHAPES,
        "claude://claude.ai/mcp-auth-callback/sdk",
        "http://[::1]:8080/callback",
        "https://askii.ai/oauth/callback",
    ],
    "GKE prod penpot-mcp manifest": [
        ...COMMON_REDIRECT_SHAPES,
        "https://askii.ai/oauth/callback",
        "https://askii-mall-developer.askii.ai/oauth/callback",
        "https://askii-mall-mcpo.askii.ai/oauth/callback",
    ],
};

test("currently configured allow-lists stay valid and keep admitting known clients", () => {
    for (const [name, entries] of Object.entries(CONFIGURED_ALLOW_LISTS)) {
        const { patterns, rejected } = compileRedirectAllowList(entries);
        assert.deepEqual(rejected, [], name);
        for (const uri of EXPECTED_REDIRECT_SHAPES[name]) {
            assert.equal(redirectUriAllowed(uri, patterns), true, `${name}: ${uri}`);
        }
    }
});

function withRedirectEnv(value: string | undefined, run: () => void): void {
    const previous = { ...process.env };
    Object.assign(process.env, {
        COGNITO_USER_POOL_ID: "ap-southeast-1_test",
        COGNITO_AWS_REGION: "ap-southeast-1",
        OIDC_CLIENT_ID: "client",
        MCP_BASE_URL: "https://design-mcp.example.com",
    });
    if (value === undefined) {
        delete process.env.MCP_ALLOWED_CLIENT_REDIRECT_URIS;
    } else {
        process.env.MCP_ALLOWED_CLIENT_REDIRECT_URIS = value;
    }
    try {
        run();
    } finally {
        process.env = previous;
    }
}

test("config reads an unset or blank allow-list as allow-all", () => {
    for (const value of [undefined, "", "   "]) {
        withRedirectEnv(value, () => assert.equal(loadMonetaAuthConfig().allowedClientRedirectUris, null));
    }
});

test("config reads a set allow-list with no entries as deny-all, not allow-all", () => {
    for (const value of [",", " , ,"]) {
        withRedirectEnv(value, () => assert.deepEqual(loadMonetaAuthConfig().allowedClientRedirectUris, []));
    }
});

test("config keeps every entry of a set allow-list", () => {
    withRedirectEnv(" https://*.example.com/cb , cursor://* ", () =>
        assert.deepEqual(loadMonetaAuthConfig().allowedClientRedirectUris, ["https://*.example.com/cb", "cursor://*"])
    );
});

function recordingLogger(): { logger: Logger; errors: unknown[][] } {
    const errors: unknown[][] = [];
    const logger = {
        info: () => {},
        warn: () => {},
        error: (...args: unknown[]) => errors.push(args),
    } as unknown as Logger;
    return { logger, errors };
}

function registration(redirectUri: string): OAuthClientInformationFull {
    return { client_id: `client-${redirectUri}`, client_id_issued_at: 1_700_000_000, redirect_uris: [redirectUri] };
}

test("registerClient admits a one-label subdomain and refuses a deeper one", async () => {
    const { logger } = recordingLogger();
    const clients = new MonetaClientsStore(new MemoryStore(), ["https://*.example.com/cb"], logger);

    await clients.registerClient(registration("https://a.example.com/cb"));
    await assert.rejects(clients.registerClient(registration("https://a.b.example.com/cb")), /not allowed/);
    await assert.rejects(clients.registerClient(registration("https://example.com/cb")), /not allowed/);
});

test("registerClient refuses everything when no entry is valid and logs each bad entry", async () => {
    const { logger, errors } = recordingLogger();
    const clients = new MonetaClientsStore(new MemoryStore(), ["https://*", "cursor://*"], logger);

    await assert.rejects(clients.registerClient(registration("https://claude.ai/cb")), /not allowed/);
    await assert.rejects(clients.registerClient(registration("cursor://anything/cb")), /not allowed/);
    assert.equal(errors.length, 3);
});

test("registerClient refuses a deny-all list from a blank-entries value", async () => {
    const { logger } = recordingLogger();
    const clients = new MonetaClientsStore(new MemoryStore(), [], logger);

    await assert.rejects(clients.registerClient(registration("http://localhost:3000/cb")), /not allowed/);
});
