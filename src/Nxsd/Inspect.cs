using System.Buffers.Binary;
using System.Text.Json;
using LibHac.Common.Keys;
using LibHac.FsSystem;
using LibHac.Tools.FsSystem;
using NcaHeader = LibHac.Tools.FsSystem.NcaUtils.NcaHeader;

namespace Nxsd;

public partial class Stage
{
    static void CheckKeys(KeySet keys, NcaHeader header)
    {
        int index = Math.Max(0, header.KeyGeneration - 1);
        if (header.HasRightsId)
        {
            if (index >= keys.TitleKeks.Length || keys.TitleKeks[index].IsZeros())
                throw new InvalidDataException($"titlekek_{index:x2}");
            return;
        }
        int area = header.KeyAreaKeyIndex;
        string name = area switch
        {
            0 => "application", 1 => "ocean", 2 => "system",
            _ => throw new InvalidDataException("invalid key area index")
        };
        if (index >= keys.KeyAreaKeys.Length || keys.KeyAreaKeys[index][area].IsZeros())
            throw new InvalidDataException($"key_area_key_{name}_{index:x2}");
    }

    // Bytes one NCA takes on the card: NAX0 header 0x4000 plus the NCA padded to 16, in parts of 0xFFFF0000 bytes, each part rounded up to the allocation unit,
    // plus one allocation unit for the NCA directory (as Apply.CheckSpace counts it; a new bucket directory is not included).
    internal static long InstalledBytes(long ncaSize, long unit)
    {
        if (unit < 1) unit = 1;
        long left = 0x4000 + (ncaSize + 15) / 16 * 16, total = unit;
        while (left > 0)
        {
            long part = Math.Min(left, 0xFFFF0000L);
            total += (part + unit - 1) / unit * unit;
            left -= part;
        }
        return total;
    }

    // stream: after "inspect ready" the card is not opened again, and each file prints one "inspected <json>" line (the report entry)
    // as soon as it is done. Everything that touches the card (free space, key folder, path checks) happens before "ready".
    internal static int Inspect(string sd, string keysDir, List<string> paths, string output, KeySet keys = null, bool stream = false)
    {
        sd = Path.GetFullPath(sd);
        output = Path.GetFullPath(output);
        Probe.CheckOut(sd, output);
        Apply.CheckPath(output);
        string realSd = FinalPath(sd);   // resolved before "ready": it opens the card root
        Probe.CheckOut(realSd, FinalPath(output));
        var (card_free_bytes, allocation_unit) = Apply.CardSpace(sd);
        if (keys == null)
        {
            keys = KeySet.CreateDefaultKeySet();
            string prod = Path.Combine(keysDir ?? Path.Combine(sd, "switch"), "prod.keys");
            if (File.Exists(prod)) ExternalKeyReader.ReadKeyFile(keys, prod, null, null, null);
        }

        var files = new List<object>();
        if (stream) { Console.WriteLine("inspect ready"); Console.Out.Flush(); }
        foreach (string path in paths)
        {
            // control characters in a name must not split the line (a forged "inspected" line)
            Console.WriteLine($"inspect {files.Count + 1} {paths.Count} {string.Concat(Path.GetFileName(path).Select(c => char.IsControl(c) ? '?' : c))}");
            Console.Out.Flush();
            string file = path;
            try
            {
                file = Path.GetFullPath(path);
                if (stream && (Probe.Within(sd, file) || Probe.Within(realSd, file)))
                    throw new InvalidDataException("the package is on the card; --stream does not read the card");
                using var storage = new LocalStorage(file, FileAccess.Read);
                using var pfs = Package.Open(storage, keys);
                var parsed = new List<Title>();
                ReadTitles(file, pfs, keys, parsed);
                if (parsed.Count == 0) throw new InvalidDataException("no installable titles");
                var titles = parsed.Select(t => new
                {
                    title_id = t.Cnmt.Id.ToString("x16"),
                    application_id = t.Cnmt.ApplicationId.ToString("x16"),
                    type = $"0x{t.Cnmt.Type:x2}",
                    version = t.Cnmt.Version,
                    size = t.Ncas.Sum(n => n.Size),
                    installed_bytes = t.Ncas.Sum(n => InstalledBytes(n.Size, allocation_unit)),
                    required_system_version = t.Cnmt.Type is 0x80 or 0x81 && t.Cnmt.Ext.Length >= 12
                        ? BinaryPrimitives.ReadUInt32LittleEndian(t.Cnmt.Ext.AsSpan(8)) : (uint?)null,
                    key_generation = t.Ncas.Max(n => n.Generation)
                }).ToArray();
                files.Add(new { file, ok = true, error = (string)null, installed_bytes = titles.Sum(t => t.installed_bytes), titles });
            }
            catch (Exception e)
            {
                string error = e is MissingKeyException ? "missing decryption key" : Probe.Err(e);
                files.Add(new { file, ok = false, error, installed_bytes = 0L, titles = Array.Empty<object>() });
            }
            finally
            {
                keys.ExternalKeySet.Clear();
                if (stream) { Console.WriteLine("inspected " + JsonSerializer.Serialize(files[^1])); Console.Out.Flush(); }
            }
        }
        Directory.CreateDirectory(Path.GetDirectoryName(output));
        File.WriteAllText(output, JsonSerializer.Serialize(new { card_free_bytes, allocation_unit, files }));
        return 0;
    }
}
