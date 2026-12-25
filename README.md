# redborder-reputation

redborder-reputation answers the reputation (score) of hashes, ips and urls.
It reads the score sets of aerospike, asks the online reputation providers when needed, and gives the lists that the sensors copy.
It replaces the Java `rb-reputation` and keeps its API, so its clients do not change.
Today the only client is the mail gateway (`rb_mail_dissection` and `rb_sync_mail_cache`).

## Build

```sh
make build    # bin/redborder-reputation
make test     # go test -race ./...
make rpm      # mock build, packaging/rpm/pkgs
```

## API

The service listens on `listen` (0.0.0.0:7777), and nginx publishes it at `https://rb-reputation.<cdomain>`. Every path starts with `/reputation/v1/malware`.

| Method and path | Request | Answer |
|---|---|---|
| `POST /query` | `{"hash"\|"ip"\|"url": value or [values], "process": "agile"\|"complete", "response": "simple"\|"verbose", "http": "synchronous"\|"asynchronous", "timeout": "30S"}` | `[{"hash": …, "score": n, "uploaded": bool}, …]`, one per key. Verbose adds every bin of the record. |
| `POST /status` | `{"hash": …}` | `{"hash": …, "finish": bool}`: whether vortex finished the analysis of the file |
| `GET /total[/{hash\|ip\|url}]` | – | `{"last_release": "<release>", "data": [{"<type>": key, "score": n}, …]}` |
| `GET /incremental` | – | `{"last_release": "<release>"}` |
| `GET /incremental/{release}[/{type}]` | – | Same as `/total`, with the keys changed since the release. A release that is not valid, or is older than `lists.max_age`, gives 404 `"<release> Not found!"`: the client then does a full sync. |

Score values:

| Value | Meaning |
|---|---|
| `0..100` | Score |
| `-1` | Unknown |
| `-2` | White list, only in the lists |
| `-3` | Black list, only in the lists |

In `/query`, a black-listed key scores 100 and a white-listed one scores 0.

The fields of a query:
- `process: agile` (the default) asks the providers only for keys they were not asked about, or were asked about longer than `query.recheck` ago, and never for listed keys. `complete` always asks them.
- `timeout` is a number and a unit (`MS`, `S`, `M`, `H` or `D`), capped at `query.max_timeout`. When it ends, the answer has the scores known so far.

## Score

The service uses the same rules as the file loaders of redborder-vortex (`plugins/malware.py`), so that every writer of the sets gives the same result:

- The online providers write `rt_<provider>` (`rt_virustotal`, `rt_metascan`, `rt_otx`) and the section score `g_rt_score`.
- Vortex writes `fb_<loader>` and `g_fb_score`.
- A section score is round(Σ bin × weight) over its bins with a value > 0. A bin that is not in `weights.yml` counts with 0.1.
- `score` is 100 for `list_type: black`, 0 for `list_type: white`, and otherwise the highest section score. With no section, it is the stored `score`, or -1.

`weights.yml` has the format of vortex's, and SIGHUP (`systemctl reload`) reloads it.

## Providers

| Provider | Enabled | Kinds | Score |
|---|---|---|---|
| VirusTotal API v3 | `providers.virustotal.api_key` | hash, ip, url | malicious × 100 / (malicious + suspicious + undetected + harmless) |
| MetaDefender v4 (bin `rt_metascan`) | `providers.metadefender.api_key` | hash, ip, url | detected × 100 / engines or sources |
| AlienVault OTX | `providers.otx.enabled` | ip | min(100, pulses × `score_per_pulse`) |

How the answers are handled:
- Internal ips (private, loopback, link local, CGNAT) score 0 without asking.
- A key that a provider does not know is saved as -1.
- A provider that does not answer (network, quota) is not saved, so it is asked again on the next query.
- `providers.proxy` applies to all of them.

## Lists

There is no ZooKeeper and no leader. A release is the time of a list, in unix milliseconds. `/incremental/{release}` scans the sets with an aerospike filter on the last update time of the records, so every manager gives the same answer and a restart loses nothing. Changes from every writer count: vortex, the webui lists and this service. `lists.overlap` is subtracted from the release, to cover the clock skew between the managers.

A record is in the lists only if the scan can find its key: the service sends the key with what it writes (`SendKey`) and also writes the key bin (`hash`, `ip`, `url`). For the other writers, it uses the key bin when they write it.

## Differences from the Java rb-reputation

- The aerospike client works with server 8, and one client is shared by every request (the Java version had 300 workers, each with its own clients).
- The incremental lists are computed from aerospike, not kept in memory on each node.
- The score follows vortex (see above).
- `uploaded` and `/status` read `controlFiles.s3_uuids`, which vortex writes. `s3_uri` and `hdfs_uuids` are still accepted.
- The lists do not have `uploaded` (the mail gateway does not use it), and leave out keys with score -1.
- The following answer differently, and better:
  - a timeout answers the known scores (Java: `null`);
  - a bad `process`, `response` or `http` gives 400 (Java: 500);
  - `/status` of an unknown file gives `finish: false` (Java: 500);
  - lists of keys work (Java ignored them);
  - IPv6 is accepted;
  - the minimum timeout is not 1 minute.
- VirusTotal uses API v3, OTX is normalized to 0..100, and the outbound proxy works.
