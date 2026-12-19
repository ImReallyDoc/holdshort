"""Holdshort in front of real, official MCP servers, compared call by call with a direct connection.

Not part of the pytest suite (it needs Node and the servers from npm). CI runs it; to run it yourself:

    npm install --prefix /tmp/mcp @modelcontextprotocol/server-filesystem@1.0.0 \\
        @modelcontextprotocol/server-everything@1.0.0 @modelcontextprotocol/server-memory@1.0.0
    python tests/real_servers.py /tmp/mcp/node_modules/.bin

It exits non-zero if any result differs between "direct" and "through Holdshort".
"""
import asyncio, base64, json, os, re, shutil, sys, tempfile, threading, time
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
import mcp.types as T

BIN = (sys.argv[1] if len(sys.argv) > 1 else os.environ.get("MCP_BIN", "node_modules/.bin")).rstrip("/") + "/"
ROOT = str(Path(__file__).resolve().parents[1])
sys.path.insert(0, ROOT)
from holdshort.store import Store

PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
counts = {}

def dump(x):
    return x.model_dump(by_alias=True, exclude_none=True, mode="json") if hasattr(x, "model_dump") else x

async def sampling_cb(ctx, params):
    counts["sampling"] = counts.get("sampling", 0) + 1
    return T.CreateMessageResult(role="assistant", content=T.TextContent(type="text", text="sampled-ok"), model="test-model", stopReason="endTurn")

async def elicit_cb(ctx, params):
    counts["elicit"] = counts.get("elicit", 0) + 1
    return T.ElicitResult(action="decline")

async def roots_cb(ctx):
    return T.ListRootsResult(roots=[])

async def log_cb(params):
    counts["log"] = counts.get("log", 0) + 1

async def run(params, script, label):
    out = {}
    async with stdio_client(params) as (r, w):
        kw = dict(sampling_callback=sampling_cb, elicitation_callback=elicit_cb, list_roots_callback=roots_cb, logging_callback=log_cb)
        async with ClientSession(r, w, **kw) as s:
            init = await s.initialize()
            out["init.caps"] = sorted(dump(init)["capabilities"])
            out["init.proto"] = dump(init)["protocolVersion"]
            for key, fn in script:
                t = time.time()
                try:
                    out[key] = dump(await asyncio.wait_for(fn(s), 60))
                except Exception as e:
                    out[key] = {"EXC": type(e).__name__ + ": " + str(e)[:300]}
                out.setdefault("_ms", {})[key] = round((time.time() - t) * 1000)
    return out

def norm(v, subs):
    s = json.dumps(v, sort_keys=True, default=str)
    for a, b in subs:
        s = s.replace(a, b)
    s = re.sub(r'\d{4}-\d\d-\d\dT[\d:.]+Z?', '<TIME>', s)
    s = re.sub(r'(created|modified|accessed)[^,"]*', r'\1 <T>', s)
    s = re.sub(r'[A-Z][a-z]{2} [A-Z][a-z]{2} \d\d \d{4} [\d:]+ GMT[^"\\\\]*', '<T>', s)
    return json.loads(s)

def holdshort(home, name, cmd):
    env = dict(os.environ, HOLDSHORT_HOME=str(home), PYTHONPATH=ROOT, HOLDSHORT_MANAGED_POLICY=str(home / "none.toml"), HOLDSHORT_AGENT="compat")
    home.mkdir(parents=True, exist_ok=True)
    (home / "policy.toml").write_text("[notify]\ndesktop = false\n")
    return StdioServerParameters(command=sys.executable, args=["-m", "holdshort", "run", "--name", name, "--", *cmd], env=env, cwd=ROOT)

def approver(store, stop, seen):
    while not stop.is_set():
        for a in store.pending():
            seen.append((a["tool"], a.get("reasons") or a.get("reason")))
            store.decide(a["id"], "approved")
        time.sleep(0.05)

def compare(name, direct, via, subs_d, subs_v, ignore=()):
    bad = 0
    for k in direct:
        if k in ("_ms",) or k in ignore:
            continue
        a, b = norm(direct[k], subs_d), norm(via.get(k), subs_v)
        if a != b:
            bad += 1
            print(f"  DIFF {name}:{k}\n     direct: {json.dumps(a)[:420]}\n     holdshort : {json.dumps(b)[:420]}")
    print(f"{name}: {len([k for k in direct if k != '_ms' and k not in ignore])} operations compared, {bad} differ")
    return bad

def call(tool, args=None, **kw):
    return lambda s: s.call_tool(tool, args or {}, **kw)

async def fs_suite(tmp):
    def script(d):
        async def prog(*a): counts["progress"] = counts.get("progress", 0) + 1
        return [
            ("tools", lambda s: s.list_tools()),
            ("allowed", call("list_allowed_directories")),
            ("write", call("write_file", {"path": f"{d}/a.txt", "content": "line one\nline two\n"})),
            ("read_text", call("read_text_file", {"path": f"{d}/a.txt"})),
            ("read_head", call("read_text_file", {"path": f"{d}/a.txt", "head": 1})),
            ("read_file", call("read_file", {"path": f"{d}/a.txt"})),
            ("mkdir", call("create_directory", {"path": f"{d}/sub/deep"})),
            ("write2", call("write_file", {"path": f"{d}/sub/b.md", "content": "# title\n" + "x" * 3000})),
            ("read_many", call("read_multiple_files", {"paths": [f"{d}/a.txt", f"{d}/sub/b.md", f"{d}/missing.txt"]})),
            ("edit_dry", call("edit_file", {"path": f"{d}/a.txt", "edits": [{"oldText": "line two", "newText": "LINE 2"}], "dryRun": True})),
            ("edit", call("edit_file", {"path": f"{d}/a.txt", "edits": [{"oldText": "line two", "newText": "LINE 2"}]})),
            ("ls", call("list_directory", {"path": d})),
            ("ls_sizes", call("list_directory_with_sizes", {"path": d})),
            ("tree", call("directory_tree", {"path": d})),
            ("move", call("move_file", {"source": f"{d}/a.txt", "destination": f"{d}/sub/a-moved.txt"})),
            ("search", call("search_files", {"path": d, "pattern": "**/*.md"})),
            ("media", call("read_media_file", {"path": f"{d}/pic.png"})),
            ("outside", call("read_text_file", {"path": "/etc/passwd"})),
            ("missing", call("read_text_file", {"path": f"{d}/nope.txt"})),
            ("badargs", call("write_file", {"path": 42})),
            ("nosuchtool", call("does_not_exist", {})),
            ("overwrite", call("write_file", {"path": f"{d}/sub/b.md", "content": "replaced\n"})),
        ]
    da, db = tmp / "direct", tmp / "viaholdshort"
    for d in (da, db):
        d.mkdir(); (d / "pic.png").write_bytes(PNG)
    direct = await run(StdioServerParameters(command=BIN + "mcp-server-filesystem", args=[str(da)]), script(str(da)), "direct")
    home = tmp / "home-fs"; home.mkdir()
    store = Store(home / "holdshort.db"); stop = threading.Event(); seen = []
    threading.Thread(target=approver, args=(store, stop, seen), daemon=True).start()
    via = await run(holdshort(home, "files", [BIN + "mcp-server-filesystem", str(db)]), script(str(db)), "holdshort")
    stop.set()
    # tools: Holdshort adds its own; everything else must be identical
    dt = {t["name"]: t for t in direct["tools"]["tools"]}; vt = {t["name"]: t for t in via["tools"]["tools"]}
    extra = sorted(set(vt) - set(dt)); missing = sorted(set(dt) - set(vt))
    changed = [n for n in dt if n in vt and norm(dt[n], [(str(da), "<D>")]) != norm(vt[n], [(str(db), "<D>")])]
    print(f"filesystem tools: {len(dt)} direct, {len(vt)} via Holdshort; added by Holdshort: {extra}; missing: {missing}; altered: {changed}")
    bad = compare("filesystem", direct, via, [(str(da), "<D>")], [(str(db), "<D>")], ignore=("tools",))
    print("  held for approval (auto-approved here):", sorted({t for t, _ in seen}))
    ev = store.events(limit=500) if hasattr(store, "events") else []
    dec = {}
    for e in ev:
        if e.get("kind") in ("call", "tool_call", "decision") or e.get("tool"):
            dec.setdefault(e.get("tool"), set()).add(e.get("decision"))
    print("  decisions by tool:", {k: sorted(x for x in v if x) for k, v in sorted(dec.items(), key=lambda kv: str(kv[0])) if k})
    print("  timings ms (direct -> holdshort):", {k: (direct["_ms"][k], via["_ms"].get(k)) for k in ("read_text", "write", "tree", "media")})
    return bad, home, db

async def everything_suite(tmp):
    async def prog(*a): counts["progress"] = counts.get("progress", 0) + 1
    async def resources(s):
        r = await s.list_resources(); out = {"n": len(r.resources)}
        for res in r.resources[:3]:
            out[str(res.uri)] = dump(await s.read_resource(res.uri))
        return out
    async def prompts(s):
        r = await s.list_prompts(); out = {"names": sorted(p.name for p in r.prompts)}
        for p in r.prompts:
            args = {a.name: ("1" if "id" in a.name.lower() else "Seoul") for a in (p.arguments or [])}
            try: out[p.name] = dump(await s.get_prompt(p.name, args))
            except Exception as e: out[p.name] = "EXC " + str(e)[:120]
        return out
    script = [
        ("tools", lambda s: s.list_tools()),
        ("ping", lambda s: s.send_ping()),
        ("echo", call("echo", {"message": "héllo wörld ✓ 日本語"})),
        ("sum", call("get-sum", {"a": 2, "b": 40})),
        ("annotated", call("get-annotated-message", {"messageType": "error", "includeImage": True})),
        ("links", call("get-resource-links", {"count": 3})),
        ("reference", call("get-resource-reference", {"resourceType": "Text", "resourceId": 1})),
        ("structured", call("get-structured-content", {"location": "Chicago"})),
        ("image", call("get-tiny-image")),
        ("long", call("trigger-long-running-operation", {"duration": 2, "steps": 4}, progress_callback=prog)),
        ("sampling", call("trigger-sampling-request", {"prompt": "say hi", "maxTokens": 20})),
        ("elicit", call("trigger-elicitation-request", {})),
        ("resources", resources),
        ("templates", lambda s: s.list_resource_templates()),
        ("prompts", prompts),
        ("loglevel", lambda s: s.set_logging_level("debug")),
        ("big", call("echo", {"message": "A" * 150_000})),
    ]
    counts.clear()
    direct = await run(StdioServerParameters(command=BIN + "mcp-server-everything", args=[]), script, "direct"); cd = dict(counts)
    home = tmp / "home-ev"; home.mkdir()
    store = Store(home / "holdshort.db"); stop = threading.Event(); seen = []
    threading.Thread(target=approver, args=(store, stop, seen), daemon=True).start()
    counts.clear()
    via = await run(holdshort(home, "everything", [BIN + "mcp-server-everything"]), script, "holdshort"); cv = dict(counts)
    stop.set()
    dt = {t["name"] for t in direct["tools"]["tools"]}; vt = {t["name"] for t in via["tools"]["tools"]}
    print(f"everything tools: {len(dt)} direct, {len(vt)} via Holdshort; added by Holdshort: {sorted(vt - dt)}; missing: {sorted(dt - vt)}")
    print("  callbacks direct:", cd, "| via Holdshort:", cv)
    bad = compare("everything", direct, via, [], [], ignore=("tools",))
    print("  held for approval:", seen)
    print("  capabilities direct:", direct["init.caps"], "| via:", via["init.caps"])
    return bad

async def memory_suite(tmp):
    def script(): return [
        ("tools", lambda s: s.list_tools()),
        ("create", call("create_entities", {"entities": [{"name": "Julian", "entityType": "person", "observations": ["builds Holdshort"]}]})),
        ("relate", call("create_relations", {"relations": [{"from": "Julian", "to": "Julian", "relationType": "knows"}]})),
        ("observe", call("add_observations", {"observations": [{"entityName": "Julian", "contents": ["lives in Korea"]}]})),
        ("graph", call("read_graph")),
        ("search", call("search_nodes", {"query": "Holdshort"})),
        ("open", call("open_nodes", {"names": ["Julian"]})),
        ("delete", call("delete_entities", {"entityNames": ["Julian"]})),
        ("graph2", call("read_graph")),
    ]
    def p(f): return dict(os.environ, MEMORY_FILE_PATH=str(f))
    direct = await run(StdioServerParameters(command=BIN + "mcp-server-memory", args=[], env=p(tmp / "m1.json")), script(), "direct")
    home = tmp / "home-mem"; home.mkdir()
    store = Store(home / "holdshort.db"); stop = threading.Event(); seen = []
    threading.Thread(target=approver, args=(store, stop, seen), daemon=True).start()
    bp = holdshort(home, "memory", [BIN + "mcp-server-memory"]); bp.env["MEMORY_FILE_PATH"] = str(tmp / "m2.json")
    via = await run(bp, script(), "holdshort"); stop.set()
    bad = compare("memory", direct, via, [], [], ignore=("tools",))
    print("  held for approval:", sorted({t for t, _ in seen}))
    return bad


# ---- over HTTP, and through the Holdshort gateway ----
import socket
import subprocess
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
import httpx2 as httpx


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def wait_port(port, t=20):
    end = time.time() + t
    while time.time() < end:
        try: socket.create_connection(("127.0.0.1", port), 0.5).close(); return True
        except OSError: time.sleep(0.2)
    return False

async def over_http(url, script, headers=None):
    out = {}
    kw = dict(sampling_callback=sampling_cb, elicitation_callback=elicit_cb, list_roots_callback=roots_cb, logging_callback=log_cb)
    client = create_mcp_http_client(headers=headers or {})
    async with client:
        async with streamable_http_client(url, http_client=client) as streams:
            async with ClientSession(streams[0], streams[1], **kw) as s:
                init = await s.initialize(); out["init.proto"] = dump(init)["protocolVersion"]
                for key, fn in script:
                    t0 = time.time()
                    try: out[key] = dump(await asyncio.wait_for(fn(s), 20)); out.setdefault("_ms", {})[key] = round((time.time()-t0)*1000)
                    except Exception as e: out[key] = {"EXC": type(e).__name__ + ": " + str(e)[:200]}
    return out

async def prog(*a): counts["progress"] = counts.get("progress", 0) + 1
SCRIPT = [
    ("tools", lambda s: s.list_tools()),
    ("echo", call("echo", {"message": "over http ✓"})),
    ("sum", call("get-sum", {"a": 20, "b": 22})),
    ("structured", call("get-structured-content", {"location": "Chicago"})),
    ("image", call("get-tiny-image")),
    ("long", call("trigger-long-running-operation", {"duration": 2, "steps": 4}, progress_callback=prog)),
    ("sampling", call("trigger-sampling-request", {"prompt": "say hi", "maxTokens": 20})),
    ("resources", lambda s: s.list_resources()),
    ("prompts", lambda s: s.list_prompts()),
]


async def http_and_gateway(tmp):
    bad = 0
    port = free_port()
    srv = subprocess.Popen([BIN + "mcp-server-everything", "streamableHttp"], env=dict(os.environ, PORT=str(port)),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert wait_port(port), "everything server (http) did not start"
        url = f"http://127.0.0.1:{port}/mcp"
        counts.clear(); direct = await over_http(url, SCRIPT); cd = dict(counts)
        # 1. holdshort run --url  (client speaks stdio to Holdshort, Holdshort speaks HTTP to the server)
        home = tmp / "h1"; home.mkdir()
        store = Store(home / "holdshort.db"); stop = threading.Event(); seen = []
        threading.Thread(target=approver, args=(store, stop, seen), daemon=True).start()
        env = dict(os.environ, HOLDSHORT_HOME=str(home), PYTHONPATH=ROOT, HOLDSHORT_MANAGED_POLICY=str(home / "none.toml"))
        (home / "policy.toml").write_text("[notify]\ndesktop = false\n")
        p = StdioServerParameters(command=sys.executable, args=["-m", "holdshort", "run", "--name", "ev-http", "--url", url], env=env, cwd=ROOT)
        counts.clear(); via = await run(p, SCRIPT, "holdshort-url"); cv = dict(counts); stop.set()
        via.pop("init.caps", None)
        print("callbacks direct:", cd, "| via holdshort --url:", cv)
        bad += compare("everything over HTTP (holdshort run --url)", direct, via, [], [], ignore=("tools", "init.caps", "_ms"))

        # 2. gateway: client speaks HTTP to the Holdshort gateway with a token; gateway runs the real servers
        home2 = tmp / "h2"; home2.mkdir(); work = tmp / "gwfiles"; work.mkdir(); (work / "hello.txt").write_text("hello from gateway\n")
        gport = free_port()
        (home2 / "gateway.toml").write_text(f'''[gateway]\nlisten = "127.0.0.1:{gport}"\n\n[[server]]\nname = "files"\ncommand = ["{BIN}mcp-server-filesystem", "{work}"]\n\n[[server]]\nname = "everything"\ncommand = ["{BIN}mcp-server-everything"]\n''')
        (home2 / "policy.toml").write_text("[notify]\ndesktop = false\n")
        env2 = dict(os.environ, HOLDSHORT_HOME=str(home2), PYTHONPATH=ROOT, HOLDSHORT_MANAGED_POLICY=str(home2 / "none.toml"), HOLDSHORT_GATEWAY_CONFIG=str(home2 / "gateway.toml"))
        tok = subprocess.run([sys.executable, "-m", "holdshort", "gateway", "token", "add", "compat-app"], env=env2, cwd=ROOT, capture_output=True, text=True).stdout
        token = next(l.strip() for l in tok.splitlines() if l.strip().startswith("blg_"))
        gw = subprocess.Popen([sys.executable, "-m", "holdshort", "gateway", "serve"], env=env2, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            assert wait_port(gport), "gateway did not start"
            store2 = Store(home2 / "holdshort.db"); stop2 = threading.Event(); seen2 = []
            threading.Thread(target=approver, args=(store2, stop2, seen2), daemon=True).start()
            H = {"Authorization": f"Bearer {token}"}
            counts.clear(); gv = await over_http(f"http://127.0.0.1:{gport}/mcp/everything", SCRIPT, H); cg = dict(counts)
            print("callbacks via gateway:", cg)
            # The gateway can't carry a server's question back to the client, so it doesn't promise sampling:
            # the server then doesn't offer its sampling tool at all. Everything else must match.
            offered = {t["name"] for t in gv["tools"]["tools"]}
            if "trigger-sampling-request" in offered:
                bad += 1; print("  DIFF gateway still offers the sampling tool")
            bad += compare("everything via Holdshort gateway", direct, gv, [], [], ignore=("tools", "sampling", "_ms"))
            fs = await over_http(f"http://127.0.0.1:{gport}/mcp/files", [
                ("read", call("read_text_file", {"path": f"{work}/hello.txt"})),
                ("write", call("write_file", {"path": f"{work}/new.txt", "content": "via gateway"})),
                ("ls", call("list_directory", {"path": str(work)}))], H)
            stop2.set()
            print("gateway files:", {k: ((v.get("content") or [{}])[0].get("text", str(v))[:70].replace("\n", " ") if isinstance(v, dict) else v) for k, v in fs.items()})
            print("gateway held:", sorted({t for t, _ in seen2}))
            # no token / wrong token / wrong server
            async with httpx.AsyncClient() as c:
                body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x", "version": "1"}}}
                hh = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
                r1 = await c.post(f"http://127.0.0.1:{gport}/mcp/files", json=body, headers=hh)
                r2 = await c.post(f"http://127.0.0.1:{gport}/mcp/files", json=body, headers=hh | {"Authorization": "Bearer blg_wrong"})
                r3 = await c.post(f"http://127.0.0.1:{gport}/mcp/nope", json=body, headers=hh | H)
                r4 = await c.post(f"http://127.0.0.1:{gport}/mcp/files", json=body, headers=hh | H | {"Host": "evil.example"})
                codes = (r1.status_code, r2.status_code, r3.status_code, r4.status_code)
                print("gateway auth (no token, wrong token, unknown server, foreign Host):", codes)
                if codes != (401, 401, 404, 403):
                    bad += 1; print("  DIFF gateway auth codes")
            texts = {k: (v.get("content") or [{}])[0].get("text", "") for k, v in fs.items() if isinstance(v, dict) and "content" in v}
            if "hello from gateway" not in texts.get("read", "") or "Successfully wrote" not in texts.get("write", "") or "write_file" not in {t for t, _ in seen2}:
                bad += 1; print("  DIFF gateway filesystem calls:", texts, seen2)
        finally:
            gw.terminate()
            try: err = gw.communicate(timeout=5)[1].decode()[-600:]
            except Exception: err = ""
            if "Traceback" in err: print("GATEWAY STDERR:", err)
    finally:
        srv.terminate()
    return bad


async def main():
    tmp = Path(tempfile.mkdtemp(prefix="holdshort-real-"))
    total, _, _ = await fs_suite(tmp)
    total += await everything_suite(tmp)
    total += await memory_suite(tmp)
    total += await http_and_gateway(tmp)
    print("TOTAL differing operations:", total)
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
