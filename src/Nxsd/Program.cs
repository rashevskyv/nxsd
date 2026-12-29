using Nxsd;

Console.OutputEncoding = new System.Text.UTF8Encoding(false);   // the GUI decodes UTF-8; paths may be non-ASCII
try
{
    if (args.Length >= 1 && args[0] == "selftest") { SelfTest.Run(); return 0; }
    if (args.Length >= 1 && args[0] == "mcp") return McpServer.Run();   // MCP over stdin/stdout, see McpServer.cs

    // options: --name value pairs; --nsp may repeat; --confirm-write is a flag
    var o = new Dictionary<string, string>(); var nsps = new List<string>(); var removes = new List<ulong>(); var moves = new List<ulong>(); bool confirm = false, force = false, discardRollback = false, streamed = false, planOnly = false;
    for (int i = 1; i < args.Length; i++)
    {
        if (args[i] == "--confirm-write") confirm = true;
        else if (args[i] == "--plan")   // dry run: PLAN lines only, never writes
        {
            // elsewhere it would be read as "--plan <value>" or ignored, and "apply ... --confirm-write --plan" would write
            if (args[0] != "restore") throw new ArgumentException("--plan is only supported by restore");
            planOnly = true;
        }
        else if (args[i] == "--force") force = true;
        else if (args[i] == "--discard-rollback") discardRollback = true;
        else if (args[i] == "--stream" && args[0] == "inspect") streamed = true;
        else if (args[i] == "--nsp-list")
        {
            if (args[0] is not ("stage" or "inspect") || i + 1 >= args.Length || args[i+1].StartsWith("--") ||
                nsps.Count != 0 || o.ContainsKey("--nsp-list"))
                throw new ArgumentException("use --nsp-list FILE once, instead of --nsp, with stage or inspect");
            o["--nsp-list"] = args[++i];
            nsps.AddRange(Package.ReadList(args[i]));
        }
        else if (args[i] == "--nsp")
        {
            if (o.ContainsKey("--nsp-list")) throw new ArgumentException("choose --nsp or --nsp-list");
            int first = i + 1;
            while (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal)) nsps.Add(args[++i]);
            if (i < first) throw new ArgumentException("--nsp requires at least one file");
        }
        else if (i + 1 < args.Length && args[i] == "--remove") removes.Add(Convert.ToUInt64(args[++i], 16));
        else if (i + 1 < args.Length && args[i] == "--move") moves.Add(Convert.ToUInt64(args[++i], 16));
        else if (i + 1 < args.Length && args[i].StartsWith("--")) o[args[i]] = args[++i];
    }
    string G(string k) => o.GetValueOrDefault(k);
    string sd = G("--sd"), keys = G("--keys"), work = G("--work");

    switch (args.Length > 0 ? args[0] : "")
    {
        case "verify-nca" when sd != null:
            if (args[^1] == "--id") throw new ArgumentException("--id requires a content ID");
            if (nsps.Count > 1) throw new ArgumentException("verify-nca accepts only one NSP");
            return VerifyNca.Run(sd, keys, G("--id"), nsps.SingleOrDefault());
        case "list-save" when sd != null && G("--id") != null: return ListSave.Run(sd, keys, G("--id"));
        case "preflight" when sd != null: return new Probe(sd, null, keys).Preflight();
        case "index-dump" when sd != null: return IndexDump.Run(sd, keys);
        case "verify-meta" when sd != null: return VerifyMeta.Run(sd, keys);
        case "inspect" when sd != null && G("--out") != null && nsps.Count > 0:
            return Stage.Inspect(sd, keys, nsps, G("--out"), stream: streamed);
        case "stage" when sd != null && work != null && (nsps.Count > 0 || removes.Count > 0 || moves.Count > 0):
            if (moves.Count > 0 && (nsps.Count > 0 || removes.Count > 0)) throw new ArgumentException("--move cannot be combined with --nsp or --remove");
            return new Stage(sd, work, nsps, keys, removes, G("--prestaged")) { Moves = moves }.Run(discardRollback);
        case "prestage" when sd != null:
            return Stage.PrestageServer(sd, keys, new StreamReader(Console.OpenStandardInput(), new System.Text.UTF8Encoding(false)));
        case "purge-trash" when sd != null: return new Apply(work ?? ".", sd, keys).PurgeTrash(confirm);
        case "probe" when sd != null: return new Probe(sd, G("--out") ?? Path.Combine(Directory.GetCurrentDirectory(), "out"), keys).Run();
        case "apply" when sd != null && work != null:
            if (G("--verify") is not (null or "full" or "quick")) throw new ArgumentException("--verify must be full or quick");
            return new Apply(work, sd, keys).Run(confirm, G("--verify") == "quick");
        case "scan-saves" when sd != null && G("--id") != null: return new Scan(sd, keys, G("--out") ?? Path.Combine(Directory.GetCurrentDirectory(), "out"), G("--id")).Run();
        case "bench-write" when sd != null:   // writes one temp file under --sd and deletes it; refuses without --confirm-write
            if (!confirm) throw new ArgumentException("refusing to write: --confirm-write is required");
            return Bench.Run(sd, G("--size"), G("--buffer"), G("--mode"));
        case "dismiss" when sd != null && work != null: return new Apply(work, sd, keys).Dismiss(confirm);
        case "pending" when sd != null && work != null: return new Apply(work, sd, keys).Pending();
        case "check-target" when sd != null && work != null: return new Apply(work, sd, keys).CheckTarget();
        case "break-half" when sd != null && work != null: return new Apply(work, sd, keys).BreakHalf(confirm);   // test helper, fakecard only
        case "restore" when sd != null && work != null: return new Apply(work, sd, keys).Restore(confirm && !planOnly, force, planOnly);
    }
}
catch (Exception e) { Console.Error.WriteLine(Probe.Err(e)); return e is ArgumentException ? 2 : 1; }

Console.WriteLine("usage: nxsd probe --sd H:\\ [--keys DIR] [--out DIR]\n       nxsd verify-nca --sd ROOT [--keys DIR] [--id HEX32[,...]] [--nsp FILE]\n       nxsd index-dump --sd ROOT [--keys DIR]   (read-only, stdout only)\n       nxsd list-save --sd ROOT --id HEX16 [--keys DIR]   (names and sizes only; refuses secret saves)\n       nxsd preflight --sd ROOT [--keys DIR]    (read-only keys and database check; last line PREFLIGHT OK or PREFLIGHT FAILED: ...)\n       nxsd verify-meta --sd H:\\ [--keys DIR]\n       nxsd stage --sd H:\\ --work DIR\\work [--nsp FILE...]... (.nsp, .nsz, .xci, .xcz) [--remove HEX16]... [--move HEX16]... (to internal memory) [--keys DIR] [--discard-rollback]\n       nxsd purge-trash --sd ROOT [--keys DIR] --confirm-write\n       nxsd apply --work DIR --sd ROOT [--keys DIR] --confirm-write [--verify full|quick]\n       nxsd restore --work DIR --sd ROOT [--keys DIR] --confirm-write [--force]\n       nxsd selftest");
Console.WriteLine("       nxsd inspect --sd ROOT [--keys DIR] (--nsp FILE... | --nsp-list FILE) --out FILE.json [--stream]\n       stage also accepts --nsp-list FILE instead of --nsp and [--prestaged DIR]\n       nxsd prestage --sd ROOT [--keys DIR]   (jobs on stdin: one JSON line {\"id\":..,\"out\":DIR,\"nsp\":[..]} each)");
return 2;
