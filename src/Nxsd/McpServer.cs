using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Nxsd;

// MCP over stdio: one JSON-RPC 2.0 message per line. Each tool runs this same program with the
// matching command line, so the commands stay the only implementation.
public static class McpServer
{
    const string ProtocolVersion = "2025-06-18";
    const string Version = "0.2.1";
    const int MaxOutputChars = 4 << 20;

    sealed record Tool(string Name, string Description, string[] Required, JsonObject Props,
        Func<JsonObject, List<string>> Argv, Func<JsonObject, bool>? NeedsConfirm = null);

    public static int Run()
    {
        var input = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false));
        var output = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" };
        string? line;
        while ((line = input.ReadLine()) != null)
        {
            if (line.Trim().Length == 0) continue;
            JsonObject? reply;
            try { reply = Handle(JsonNode.Parse(line)!.AsObject()); }
            catch (Exception e) { reply = Error(null, -32700, "parse error: " + e.Message); }
            if (reply != null) output.WriteLine(reply.ToJsonString());
        }
        return 0;
    }

    static JsonObject? Handle(JsonObject msg)
    {
        var id = msg["id"]?.DeepClone();
        var method = msg["method"] is JsonValue m && m.TryGetValue(out string? s) ? s : null;
        if (method == null) return id == null ? null : Error(id, -32600, "invalid request");
        if (id == null) return null;   // a notification (e.g. notifications/initialized): no reply
        var p = msg["params"] as JsonObject ?? new JsonObject();
        try
        {
            return method switch
            {
                "initialize" => Result(id, Obj(
                    ("protocolVersion", S(ProtocolVersion)),
                    ("capabilities", Obj(("tools", new JsonObject()))),
                    ("serverInfo", Obj(("name", S("nxsd")), ("version", S(Version)))))),
                "ping" => Result(id, new JsonObject()),
                "tools/list" => Result(id, Obj(("tools", new JsonArray(Tools().Select(Describe).ToArray())))),
                "tools/call" => CallTool(id, p),
                _ => Error(id, -32601, "method not found: " + method),
            };
        }
        catch (Exception e)   // a bad argument type: report it as a tool error, not a protocol error
        {
            return Result(id, ToolResult(e.Message, true));
        }
    }

    static JsonObject CallTool(JsonNode id, JsonObject p)
    {
        var name = p["name"] is JsonValue v && v.TryGetValue(out string? n) ? n : null;
        var args = p["arguments"] as JsonObject ?? new JsonObject();
        var tool = Tools().FirstOrDefault(t => t.Name == name);
        if (tool == null) return Error(id, -32602, "unknown tool: " + name);
        foreach (var key in args.Select(kv => kv.Key))   // a misspelled "remove" must not install without it
            if (!tool.Props.ContainsKey(key)) return Result(id, ToolResult("unknown argument: " + key, true));
        foreach (var r in tool.Required)
            if (args[r] is null) return Result(id, ToolResult("missing argument: " + r, true));
        if ((tool.NeedsConfirm?.Invoke(args) ?? false) && !Flag(args, "confirm"))
            return Result(id, ToolResult("This changes the card or work folder. Call again with \"confirm\": true.", true));
        var (code, text) = RunSelf(tool.Argv(args));
        return Result(id, ToolResult($"exit code {code}\n{text}", code != 0));
    }

    // Runs this program with the given arguments. stdin is closed so no child can read the MCP pipe.
    static (int Code, string Text) RunSelf(IEnumerable<string> argv)
    {
        var psi = new ProcessStartInfo(Environment.ProcessPath!)
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false, CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in argv) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi)!;
        proc.StandardInput.Close();
        var stdout = proc.StandardOutput.ReadToEndAsync();
        var stderr = proc.StandardError.ReadToEndAsync();
        proc.WaitForExit();
        var text = (stdout.Result + stderr.Result).TrimEnd();
        if (text.Length > MaxOutputChars) text = text[..MaxOutputChars] + "\n[output cut]";
        return (proc.ExitCode, text);
    }

    // Tools are built fresh on every call: a JSON node can have only one parent.
    static List<Tool> Tools() =>
    [
        new("selftest", "Runs the built-in self test. Read-only.", [], Obj(),
            a => ["selftest"]),

        new("probe", "Read-only check of an SD card: keys, emuMMC and titles. Writes probe files to out.",
            ["sd"], Obj(("sd", StrProp(SdDesc)), ("keys", StrProp(KeysDesc)), ("out", StrProp("Output folder for probe files"))),
            a => L(new[] { "probe", "--sd", T(a, "sd") }, Opt(a, "keys", "--keys"), Opt(a, "out", "--out"))),

        new("preflight", "Read-only keys and database check. The last line is PREFLIGHT OK or PREFLIGHT FAILED.",
            ["sd"], Obj(("sd", StrProp(SdDesc)), ("keys", StrProp(KeysDesc))),
            a => L(new[] { "preflight", "--sd", T(a, "sd") }, Opt(a, "keys", "--keys"))),

        new("index_dump", "Read-only: prints the card's index database to stdout.",
            ["sd"], Obj(("sd", StrProp(SdDesc)), ("keys", StrProp(KeysDesc))),
            a => L(new[] { "index-dump", "--sd", T(a, "sd") }, Opt(a, "keys", "--keys"))),

        new("verify_meta", "Read-only check of the card's meta databases.",
            ["sd"], Obj(("sd", StrProp(SdDesc)), ("keys", StrProp(KeysDesc))),
            a => L(new[] { "verify-meta", "--sd", T(a, "sd") }, Opt(a, "keys", "--keys"))),

        new("list_save", "Read-only: lists save names and sizes for one title. Refuses secret saves.",
            ["sd", "id"], Obj(("sd", StrProp(SdDesc)), ("id", StrProp("Title ID, 16 hex digits")), ("keys", StrProp(KeysDesc))),
            a => L(new[] { "list-save", "--sd", T(a, "sd"), "--id", T(a, "id") }, Opt(a, "keys", "--keys"))),

        new("scan_saves", "Read-only scan of one title's saves into out.",
            ["sd", "id"], Obj(("sd", StrProp(SdDesc)), ("id", StrProp("Title ID, 16 hex digits")), ("keys", StrProp(KeysDesc)), ("out", StrProp("Output folder"))),
            a => L(new[] { "scan-saves", "--sd", T(a, "sd"), "--id", T(a, "id") }, Opt(a, "keys", "--keys"), Opt(a, "out", "--out"))),

        new("verify_nca", "Read-only check of registered NCA folders, optionally for some IDs or against one NSP.",
            ["sd"], Obj(("sd", StrProp(SdDesc)), ("keys", StrProp(KeysDesc)),
                ("id", StrProp("Comma-separated content IDs, 32 hex digits each")), ("nsp", StrProp("One .nsp file to compare with"))),
            a => L(new[] { "verify-nca", "--sd", T(a, "sd") }, Opt(a, "keys", "--keys"), Opt(a, "id", "--id"), Opt(a, "nsp", "--nsp"))),

        new("inspect", "Read-only: reads NSP headers and writes an inspection JSON file to out.",
            ["sd", "nsp", "out"], Obj(("sd", StrProp(SdDesc)), ("keys", StrProp(KeysDesc)),
                ("nsp", ListProp("Package files (.nsp, .nsz, .xci, .xcz)")), ("out", StrProp("Output JSON file")), ("stream", BoolProp("Read in streaming mode"))),
            a => L(new[] { "inspect", "--sd", T(a, "sd") }, Opt(a, "keys", "--keys"), Many(a, "nsp", "--nsp"),
                Opt(a, "out", "--out"), If(Flag(a, "stream"), "--stream"))),

        new("stage", "Prepares packages in the work folder. remove, move and discard_rollback need confirm true.",
            ["sd", "work"], Obj(("sd", StrProp(SdDesc)), ("work", StrProp(WorkDesc)), ("keys", StrProp(KeysDesc)),
                ("nsp", ListProp("Package files to stage")), ("remove", ListProp("Title IDs to remove from the card")),
                ("move", ListProp("Title IDs to move from the card to internal memory")),
                ("prestaged", StrProp("Folder with packages staged earlier")), ("discard_rollback", BoolProp("Discard the old rollback first")),
                ("confirm", BoolProp(ConfirmDesc))),
            a => L(new[] { "stage", "--sd", T(a, "sd"), "--work", T(a, "work") }, Opt(a, "keys", "--keys"),
                Many(a, "nsp", "--nsp"), Each(a, "remove", "--remove"), Each(a, "move", "--move"),
                Opt(a, "prestaged", "--prestaged"), If(Flag(a, "discard_rollback"), "--discard-rollback")),
            a => Strings(a, "remove").Any() || Strings(a, "move").Any() || Flag(a, "discard_rollback")),

        new("apply", "Writes staged packages to the card. Needs confirm true.",
            ["sd", "work"], Obj(("sd", StrProp(SdDesc)), ("work", StrProp(WorkDesc)), ("keys", StrProp(KeysDesc)),
                ("verify", EnumProp("full reads back every file; quick checks parts", "full", "quick")), ("confirm", BoolProp(ConfirmDesc))),
            a => L(new[] { "apply", "--work", T(a, "work"), "--sd", T(a, "sd") }, Opt(a, "keys", "--keys"),
                new[] { "--confirm-write" }, Opt(a, "verify", "--verify")),
            a => true),

        new("restore", "Rolls back the last write on the card. Needs confirm true. force overwrites newer data.",
            ["sd", "work"], Obj(("sd", StrProp(SdDesc)), ("work", StrProp(WorkDesc)), ("keys", StrProp(KeysDesc)),
                ("force", BoolProp("Restore even when the card has newer data")), ("confirm", BoolProp(ConfirmDesc))),
            a => L(new[] { "restore", "--work", T(a, "work"), "--sd", T(a, "sd") }, Opt(a, "keys", "--keys"),
                new[] { "--confirm-write" }, If(Flag(a, "force"), "--force")),
            a => true),

        new("restore_plan", "Read-only: shows what restore would do, without changing anything.",
            ["sd", "work"], Obj(("sd", StrProp(SdDesc)), ("work", StrProp(WorkDesc)), ("keys", StrProp(KeysDesc))),
            a => L(new[] { "restore", "--work", T(a, "work"), "--sd", T(a, "sd"), "--plan" }, Opt(a, "keys", "--keys"))),

        new("dismiss", "Discards the rollback data of the last write. Needs confirm true; cannot be undone.",
            ["sd", "work"], Obj(("sd", StrProp(SdDesc)), ("work", StrProp(WorkDesc)), ("keys", StrProp(KeysDesc)), ("confirm", BoolProp(ConfirmDesc))),
            a => L(new[] { "dismiss", "--sd", T(a, "sd"), "--work", T(a, "work") }, Opt(a, "keys", "--keys"), new[] { "--confirm-write" }),
            a => true),

        new("pending", "Read-only: shows whether a write is pending or unfinished.",
            ["sd", "work"], Obj(("sd", StrProp(SdDesc)), ("work", StrProp(WorkDesc)), ("keys", StrProp(KeysDesc))),
            a => L(new[] { "pending", "--sd", T(a, "sd"), "--work", T(a, "work") }, Opt(a, "keys", "--keys"))),

        new("check_target", "Read-only: checks that the work folder matches the card.",
            ["sd", "work"], Obj(("sd", StrProp(SdDesc)), ("work", StrProp(WorkDesc)), ("keys", StrProp(KeysDesc))),
            a => L(new[] { "check-target", "--sd", T(a, "sd"), "--work", T(a, "work") }, Opt(a, "keys", "--keys"))),

        new("purge_trash", "Permanently deletes removed files from the card's trash. Needs confirm true; cannot be undone.",
            ["sd"], Obj(("sd", StrProp(SdDesc)), ("keys", StrProp(KeysDesc)), ("confirm", BoolProp(ConfirmDesc))),
            a => L(new[] { "purge-trash", "--sd", T(a, "sd") }, Opt(a, "keys", "--keys"), new[] { "--confirm-write" }),
            a => true),
    ];

    const string SdDesc = "SD card root: the folder that holds the emuMMC";
    const string KeysDesc = "Folder with prod.keys (and optional title.keys)";
    const string WorkDesc = "Work folder outside the card, for staged packages and rollback data";
    const string ConfirmDesc = "Must be true for a command that changes the card or the work folder";

    static JsonObject Describe(Tool t) => Obj(
        ("name", S(t.Name)),
        ("description", S(t.Description)),
        ("inputSchema", Obj(
            ("type", S("object")),
            ("properties", t.Props),
            ("required", new JsonArray(t.Required.Select(r => (JsonNode?)S(r)).ToArray())))));

    static JsonObject ToolResult(string text, bool isError) => Obj(
        ("content", new JsonArray(Obj(("type", S("text")), ("text", S(text))))),
        ("isError", B(isError)));

    static JsonObject Result(JsonNode id, JsonNode result) => Obj(("jsonrpc", S("2.0")), ("id", id), ("result", result));

    static JsonObject Error(JsonNode? id, int code, string message) => Obj(
        ("jsonrpc", S("2.0")), ("id", id), ("error", Obj(("code", JsonValue.Create(code)!), ("message", S(message)))));

    // --- JSON helpers ---
    static JsonObject Obj(params (string Key, JsonNode? Value)[] items)
    {
        var o = new JsonObject();
        foreach (var (k, v) in items) o[k] = v;
        return o;
    }

    static JsonNode S(string v) => JsonValue.Create(v)!;
    static JsonNode B(bool v) => JsonValue.Create(v)!;
    static JsonNode StrProp(string d) => Obj(("type", S("string")), ("description", S(d)));
    static JsonNode BoolProp(string d) => Obj(("type", S("boolean")), ("description", S(d)));
    static JsonNode ListProp(string d) => Obj(("type", S("array")), ("items", Obj(("type", S("string")))), ("description", S(d)));
    static JsonNode EnumProp(string d, params string[] values) => Obj(
        ("type", S("string")), ("enum", new JsonArray(values.Select(v => (JsonNode?)S(v)).ToArray())), ("description", S(d)));

    static string T(JsonObject a, string k) => Text(a, k) ?? throw new ArgumentException("missing argument: " + k);
    // A value of the wrong type is an error: dropping it would run a different command.
    static string? Text(JsonObject a, string k) => a[k] switch
    {
        null => null,
        JsonValue v when v.TryGetValue(out string? s) => s,
        _ => throw new ArgumentException(k + " must be a string"),
    };
    static bool Flag(JsonObject a, string k) => a[k] switch
    {
        null => false,
        JsonValue v when v.TryGetValue(out bool b) => b,
        _ => throw new ArgumentException(k + " must be true or false"),
    };
    static string[] Strings(JsonObject a, string k) => a[k] switch
    {
        null => [],
        JsonArray arr => arr.Select(n => n is JsonValue v && v.TryGetValue(out string? s)
            ? s : throw new ArgumentException(k + " must be a list of strings")).ToArray(),
        _ => throw new ArgumentException(k + " must be a list of strings"),
    };
    static IEnumerable<string> Opt(JsonObject a, string k, string flag) =>
        Text(a, k) is { } s ? new[] { flag, s } : Array.Empty<string>();
    // The parser ends a file list at the next "--": such an item would become an option of its own.
    static IEnumerable<string> Many(JsonObject a, string k, string flag)
    {
        var items = Strings(a, k);
        if (items.Any(s => s.StartsWith("--", StringComparison.Ordinal)))
            throw new ArgumentException(k + " items cannot start with --");
        return items.Length > 0 ? items.Prepend(flag) : Array.Empty<string>();
    }
    static IEnumerable<string> Each(JsonObject a, string k, string flag) =>
        Strings(a, k).SelectMany(s => new[] { flag, s });
    static IEnumerable<string> If(bool on, string flag) => on ? new[] { flag } : Array.Empty<string>();
    static List<string> L(params IEnumerable<string>[] parts) => parts.SelectMany(p => p).ToList();
}
