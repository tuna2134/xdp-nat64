# xdp-nat64 説明書

`xdp-nat64` は、eBPF/XDP によるデータプレーンと Go によるコントロールプレーンで構成された、ステートフル NAT64 実装です。RFC 6052 の IPv4 埋め込み IPv6 アドレス形式、RFC 6146 の BIB・セッション管理、RFC 7915 の IPv6/IPv4 変換を実装しています。

高速パスは XDP プログラム `src/xdp_nat64.c` が担当し、XDP では直接扱いにくいパケットや処理を BPF RingBuffer 経由で Go のユーザ空間 Slow Path に委譲します。セッションと BIB の期限切れ回収は Go の GC が定期的に実行します。

---

## 1. 概要

- **実装方式**: eBPF/XDP データプレーン + Go コントロールプレーン
- **バイナリ**: `bin/xdp-nat64`（`cmd/xdp-nat64`）
- **BPF ソース**: `src/xdp_nat64.c` とヘッダ群（`src/nat64_*.h`）
- **Go パッケージ**: `pkg/nat64`
- **設定例**: [`examples/nat64.json`](../examples/nat64.json)
- **対応プロトコル**: TCP、UDP、ICMPv6/ICMPv4 Echo（Query）、および ICMP エラー変換（Slow Path）

主な機能は次のとおりです。

| 機能 | 概要 |
| --- | --- |
| アドレス変換 | RFC 6052 の `/32`, `/40`, `/48`, `/56`, `/64`, `/96` プレフィックスに対応 |
| ステートフル変換 | BIB（Binding Information Base）と双方向セッションテーブルを BPF マップで保持 |
| EIM | BIB のキーは IPv6 送信元アドレス・ポート・プロトコルのみ。宛先に依存しないマッピング |
| EIF | `eif: true` で Endpoint-Independent Filtering を有効化 |
| TCP 状態管理 | RFC 6146 の TCP 状態遷移とタイムアウトを実装 |
| Static BIB | 設定ファイルから静的な IPv6↔IPv4 バインドを登録可能 |
| Hairpinning | `hairpin: true` で NAT64 プレフィックス宛ての IPv6 トラフィックを IPv6 宛てに折り返し |
| ICMP 変換 | Echo Request/Reply は XDP 高速パス、ICMP エラーは RingBuffer + Go Slow Path |
| VLAN 維持 | 単一の 802.1Q VLAN タグを高速パス・Slow Path の両方で維持 |
| フォワーディング | `use_fib` によるカーネル FIB ルックアップ、または静的 MAC + インターフェースリダイレクト |
| GC | `CLOCK_MONOTONIC` ベースでセッションと未使用 BIB を定期回収 |
| 統計 | per-CPU カウンターを集計し、`--stats-interval` 周期でログ出力 |

---

## 2. アーキテクチャ

### 2.1 構成図

```mermaid
flowchart TD
    subgraph U["ユーザ空間 (Go: xdp-nat64)"]
        CLI["cmd/xdp-nat64<br/>設定読込・Validate"] --> LOAD["nat64.Load()<br/>BPF ロード・nat64_cfg_map 設定<br/>Static BIB 登録"]
        LOAD --> ATTACH["XDP アタッチ<br/>driver mode 優先<br/>EOPNOTSUPP または --generic で generic"]
        GC["GC goroutine<br/>CLOCK_MONOTONIC<br/>gc_interval_sec ごとに走査"]
        SP["Slow Path goroutine<br/>nat64_slowpath_rb を読む"]
        STATS["Stats ticker<br/>nat64_stats_map を集計しログ"]
        SP --> XLATE["TranslateSlowPathPacket()<br/>RFC 7915 準拠のユーザ空間変換"]
        XLATE --> TX["AF_PACKET (SOCK_RAW)<br/>egress interface へ送信"]
    end

    subgraph BPF["XDP データプレーン (src/xdp_nat64.c)"]
        IN["Ingress パケット"] --> L2["L2 解析<br/>Ethernet + 任意の 802.1Q VLAN"]
        L2 -->|"ETH_P_IPV6"| H6["nat64_handle_v6()"]
        L2 -->|"ETH_P_IP"| H4["nat64_handle_v4()"]
        L2 -->|"その他"| PASS["XDP_PASS"]

        H6 -->|"宛先が Pref64::/n"| BIB6["BIB/Session 参照・作成<br/>nat64_bib_v6 / nat64_sess_v6"]
        H4 -->|"宛先が pool_addrs"| BIB4["Session/BIB 参照<br/>nat64_sess_v4 / nat64_bib_v4"]
        BIB6 -->|"hairpin 有効かつ宛先が pool"| HP["nat64_hairpin_v6()"]
        BIB6 --> RW6["L4 書換・チェックサム更新<br/>ICMPv6↔ICMPv4 Echo"]
        BIB4 --> RW4["L4 書換・チェックサム更新<br/>ICMPv4↔ICMPv6 Echo"]
        HP --> FWD6["nat64_forward_v6()<br/>test_tx / use_fib / 静的 MAC"]
        RW6 --> FWD4["nat64_forward_v4()<br/>test_tx / use_fib / 静的 MAC"]
        RW4 --> FWD6
        FWD4 --> OUT["XDP_TX / bpf_redirect / XDP_PASS"]
        FWD6 --> OUT

        H6 -->|"ICMPv6 エラー"| PUNT["nat64_send_slowpath()"]
        H4 -->|"ICMPv4 エラー / UDP csum=0"| PUNT
        H6 -->|"IPv6 拡張ヘッダ / Fragment"| PUNT
        H4 -->|"IPv4 Fragment / IPv4 オプション"| PUNT
        PUNT --> RB[("nat64_slowpath_rb<br/>256 KiB RingBuffer")]
        RB -.->|"読み出し"| SP
    end

    subgraph M["BPF マップ"]
        MCFG[("nat64_cfg_map")]
        MBIB[("nat64_bib_v6 / nat64_bib_v4")]
        MSESS[("nat64_sess_v6 / nat64_sess_v4")]
        MSTATS[("nat64_stats_map<br/>PERCPU_ARRAY")]
        MCUR[("nat64_port_cursor")]
    end

    LOAD --> MCFG
    H6 --> MBIB
    H6 --> MSESS
    H4 --> MBIB
    H4 --> MSESS
    H6 --> MCUR
    GC --> MBIB
    GC --> MSESS
    STATS --> MSTATS
    MCFG -.-> BPF
    MBIB -.-> BPF
    MSESS -.-> BPF
    MCUR -.-> BPF
```

### 2.2 パケット処理の流れ

#### IPv6 → IPv4（`nat64_handle_v6`）

1. Ethernet（必要なら 802.1Q VLAN）を解析し、IPv6 バージョンを確認する。
2. 宛先 IPv6 アドレスが NAT64 プレフィックスに一致しない場合は `XDP_PASS`。送信元がプレフィックス内の場合はループ防止のため破棄（`drop_malformed`）。
3. RFC 6052 に従って宛先 IPv6 から IPv4 を抽出する。
4. Hop Limit が 1 以下の場合は `drop_ttl` を加算し、ICMPv6 Time Exceeded を生成して `XDP_TX` する。
5. Hop-by-Hop / Routing / Destination Options 拡張ヘッダは Slow Path に送出（理由 `IPV6_EXT_HDR`）、Fragment ヘッダは Slow Path に送出（理由 `IP_FRAGMENT`）したうえで `XDP_DROP` する。
6. IPv4 変換後の長さが `ipv4_mtu` を超える場合は `drop_mtu` を加算し、ICMPv6 Packet Too Big を生成する。
7. L4 を解析する。
   - TCP / UDP: ポートを取得。
   - ICMPv6: Echo Request / Echo Reply は高速パスで変換。ICMPv6 エラー（型 < 128）は Slow Path に送出。その他の情報メッセージ（NDP など）は `XDP_PASS`。
8. IPv6 側 BIB を検索し、なければプールアドレスとポート範囲から動的割り当てを行う。
9. `hairpin` が有効で、かつ宛先 IPv4 がプールアドレスに含まれる場合は Hairpinning 処理へ進む（ICMP は対象外）。
10. セッションを検索・作成し、TCP の場合は状態遷移とタイムアウトを更新する。
11. L4 のポート・ICMP 識別子・チェックサムを書き換える。
12. `bpf_xdp_adjust_head(ctx, 20)` で IPv6(40 バイト) を IPv4(20 バイト) に縮め、Ethernet ヘッダと IPv4 ヘッダを書き込む（単一 VLAN タグは維持）。
13. `nat64_forward_v4` で転送する。

#### IPv4 → IPv6（`nat64_handle_v4`）

1. 宛先 IPv4 が `pool_addrs` に含まれない場合は `XDP_PASS`。
2. フラグメント（MF/オフセット）は Slow Path に送出（理由 `IP_FRAGMENT`）して破棄。
3. TTL が 1 以下の場合は `drop_ttl` を加算して破棄する（ICMPv4 Time Exceeded は生成しない）。
4. IPv4 オプション（IHL > 5）は Slow Path に送出（理由 `IPV6_EXT_HDR` を流用）して破棄。
5. UDP でチェックサムが 0 の場合は Slow Path に送出（理由 `UDP_ZERO_CSUM`）する。
6. ICMPv4 のエラー（Destination Unreachable / Time Exceeded / Parameter Problem）は Slow Path に送出。Echo Request / Reply は高速パスで変換し、それ以外の ICMPv4 は `XDP_PASS`。
7. 既存セッションを検索する。なければ IPv4 側 BIB を検索し、`is_static` または `eif` が有効な場合のみセッションを新規作成する。BIB がなければ `drop_no_bib`、条件を満たさない動的 BIB なら `drop_no_session`。
8. IPv6 変換後の長さが `ipv6_mtu` を超える場合は `drop_mtu` を加算して破棄する（PTB は生成しない）。
9. L4 のポート・ICMP 識別子・チェックサムを書き換える。
10. `bpf_xdp_adjust_head(ctx, -20)` で 20 バイト拡張し、IPv6 ヘッダを書き込み、`nat64_forward_v6` で転送する。

### 2.3 BPF マップ一覧

| マップ名 | 型 | サイズ / 上限 | キー | 値 | 役割 |
| --- | --- | --- | --- | --- | --- |
| `nat64_cfg_map` | `BPF_MAP_TYPE_ARRAY` | 1 | `__u32` (0) | `struct nat64_config` | プレフィックス、プール、ポート範囲、MTU、フラグ、インターフェース、MAC などのグローバル設定 |
| `nat64_bib_v6` | `BPF_MAP_TYPE_HASH` | 65,536 | `nat64_bib_v6_key`（IPv6 アドレス、ポート、プロトコル） | `nat64_bib_entry` | IPv6 送信元トランスポートアドレス → IPv4 変換後のトランスポートアドレス |
| `nat64_bib_v4` | `BPF_MAP_TYPE_HASH` | 65,536 | `nat64_bib_v4_key`（IPv4 アドレス、ポート、プロトコル） | `nat64_bib_entry` | 逆引き用 BIB。IPv4 側から到着したパケットの検索とポート割り当ての一意性確保に使用 |
| `nat64_sess_v6` | `BPF_MAP_TYPE_HASH` | 131,072 | `nat64_sess_v6_key`（IPv6 5-tuple） | `nat64_sess_entry` | IPv6 側セッションテーブル |
| `nat64_sess_v4` | `BPF_MAP_TYPE_HASH` | 131,072 | `nat64_sess_v4_key`（IPv4 5-tuple） | `nat64_sess_entry` | IPv4 側セッションテーブル。IPv4 パケット検索用 |
| `nat64_stats_map` | `BPF_MAP_TYPE_PERCPU_ARRAY` | 1 | `__u32` (0) | `struct nat64_stats` | per-CPU 統計カウンター |
| `nat64_slowpath_rb` | `BPF_MAP_TYPE_RINGBUF` | 256 KiB (`256 * 1024`) | なし | 可変長レコード | Slow Path へのパケット送出キュー |
| `nat64_port_cursor` | `BPF_MAP_TYPE_ARRAY` | 1 | `__u32` (0) | `__u32` | 動的ポート割り当てで使用するカーソル |

BIB エントリには `addr6`, `addr4`, `port6`, `port4`, `proto`, `is_static`, `created_ns` を保持します。セッションエントリには IPv6/IPv4 の両方のアドレス・ポート、`proto`, `tcp_state`, `last_seen_ns`, `timeout_ns` を保持します。

Slow Path レコードは 16 バイトのヘッダ（`reason`, `ingress_ifindex`, `pkt_len`, `is_v6`）に続けて、Ethernet フレームの先頭最大 1,522 バイト（`NAT64_SLOWPATH_MAX_PKT`）を格納します。各レコードは `sizeof(struct nat64_slowpath_hdr) + 1522` バイトの固定サイズで RingBuffer に予約されます。

Slow Path 理由（`enum nat64_slowpath_reason` / Go の定数）:

| 値 | C 名 | Go 名 | 用途 |
| --- | --- | --- | --- |
| 1 | `ICMP_ERROR` | `SlowpathReasonICMPError` | ICMPv4/v6 エラーメッセージ |
| 2 | `IP_FRAGMENT` | `SlowpathReasonIPFragment` | IPv4/IPv6 フラグメント |
| 3 | `UDP_ZERO_CSUM` | `SlowpathReasonUDPZeroChecksum` | IPv4 UDP チェックサム 0 |
| 4 | `IPV6_EXT_HDR` | `SlowpathReasonIPv6ExtHeader` | IPv6 拡張ヘッダ、IPv4 オプション |

---

## 3. RFC 準拠状況と eBPF/XDP 制約に対する代替設計

### 3.1 RFC 6052: IPv4-Embedded IPv6 Address Format

対応プレフィックス長は `/32`, `/40`, `/48`, `/56`, `/64`, `/96` です。設定の `prefix` はマスク済み正規化（`netip.Prefix.Masked()`）されてから BPF に渡されます。

| プレフィックス長 | IPv4 アドレスの配置バイト（0 始まり） | u オクテット（バイト 8） |
| --- | --- | --- |
| `/32` | 4, 5, 6, 7 | 0 であることを検査 |
| `/40` | 5, 6, 7, 9 | 0 であることを検査 |
| `/48` | 6, 7, 9, 10 | 0 であることを検査 |
| `/56` | 7, 9, 10, 11 | 0 であることを検査 |
| `/64` | 9, 10, 11, 12 | 0 であることを検査 |
| `/96` | 12, 13, 14, 15 | プレフィックス先頭 12 バイトに含まれる |

- `nat64_rfc6052.h` の `nat64_match_prefix()` と `Go` 側の `addrMatchesPrefix()` の両方で、`/96` 以外はバイト 8（u オクテット）が 0 であることを検証します。
- プレフィックス長の抽出・埋め込みは C 実装（`nat64_extract_v4` / `nat64_embed_v4`）と Go 実装（`ExtractIPv4` / `EmbedIPv4`）で同じ配置を使用しています。
- 例示設定の `64:ff9b::/96` は RFC 6052 の Well-Known Prefix です。

### 3.2 RFC 6146: Stateful NAT64

| 項目 | 実装状況 | 詳細 |
| --- | --- | --- |
| BIB | 対応 | `nat64_bib_v6` と `nat64_bib_v4` を対で管理。動的 BIB は IPv6 送信時にプールから割り当て。Static BIB はロード時に両マップへ登録（`is_static = 1`） |
| Endpoint-Independent Mapping (EIM) | 対応 | BIB のキーは `(IPv6送信元アドレス, 送信元ポート, プロトコル)` のみで、宛先アドレス・ポートを含まない |
| Session Table | 対応 | IPv6 側と IPv4 側の 5-tuple キーで別々のマップに保持し、IPv6→IPv4 と IPv4→IPv6 の両方でセッション検索・更新・作成を行う |
| Endpoint-Independent Filtering (EIF) | 対応 | `eif: true` で有効。無効時は、既存セッションに一致するパケットか、Static BIB に一致するパケットのみ IPv4 側からの新規セッション作成を許可。独立した ADF モードの設定項目はなく、EIF 無効時の挙動はセッション/Static BIB 依存の制限的なフィルタリング |
| TCP 状態遷移マシン | 対応 | `CLOSED`, `V6_INIT`, `V4_INIT`, `ESTABLISHED`, `V4_FIN_RCV`, `V6_FIN_RCV`, `V6_FIN_V4_FIN_RCV` の 7 状態。SYN/FIN/RST をフラグから判定 |
| タイムアウト | 対応 | 下表のとおり。BPF は `bpf_ktime_get_ns()`、Go GC は `CLOCK_MONOTONIC` を使用 |
| ICMP Query | 対応 | ICMPv6 Echo Request/Reply ↔ ICMPv4 Echo Request/Reply を高速パスで変換。ICMP 識別子をポート 4/6 と対応付け。ICMP エラーは Slow Path |
| Static BIB | 対応 | JSON の `static_bib` から登録。`proto` は `tcp`, `udp`, `icmp`。ICMP はマップ上でプロトコル番号 58（ICMPv6）に正規化。TCP/UDP はポート 6/4 が非 0 必須。GC による削除対象外 |
| Hairpinning | 対応 | `hairpin: true` で有効。宛先が NAT64 プレフィックス内で、抽出した IPv4 がプールアドレスに含まれる IPv6 パケットを IPv6 宛てに折り返す。TCP/UDP 対応（ICMP は対象外）。`hairpin_pkts` を加算 |

#### TCP 状態遷移とタイムアウト

| 状態 / タイマー | 値 | 説明 |
| --- | --- | --- |
| `NAT64_TIMEOUT_TCP_INIT_NS` | 6 秒 | `V6_INIT` / `V4_INIT`（SYN 送信後、ハンドシェイク中） |
| `NAT64_TIMEOUT_TCP_TRANS_NS` | 240 秒 | FIN により遷移した過渡状態、および RST 後の `CLOSED` 保持 |
| `NAT64_TIMEOUT_TCP_EST_NS` | 7,200 秒 | `ESTABLISHED` |
| `NAT64_TIMEOUT_UDP_NS` | 300 秒 | UDP セッション |
| `NAT64_TIMEOUT_ICMP_NS` | 60 秒 | ICMP セッション |
| BIB Grace Period | 60 秒（Go: `DefaultBIBGracePeriod`） | セッションから参照されていない動的 BIB の作成後保持期間 |

状態遷移の概要:

- RST 受信時は `CLOSED` に遷移し、240 秒のタイムアウトを設定する。
- `CLOSED` で SYN を受信すると、IPv6 側からは `V6_INIT`、IPv4 側からは `V4_INIT` になる（タイムアウト 6 秒）。
- `V6_INIT` で IPv4 側から SYN を受信すると `ESTABLISHED`（7,200 秒）。`V4_INIT` で IPv6 側から SYN を受信すると `ESTABLISHED`。
- `ESTABLISHED` で FIN を受信すると、IPv6 側からは `V6_FIN_RCV`、IPv4 側からは `V4_FIN_RCV`。
- 両方向から FIN を受信すると `V6_FIN_V4_FIN_RCV` になり、240 秒のタイムアウトを設定する。
- 実装上は `TRANS` という独立した状態を持たず、`CLOSED` に遷移時のタイムアウトとして 240 秒を使用する。

GC（`pkg/nat64/gc.go`）の動作:

- `gc_interval_sec`（既定 10 秒）ごとに `GC.RunOnce(nowNs)` を実行する。`nowNs` は `CLOCK_MONOTONIC`（`unix.ClockGettime(unix.CLOCK_MONOTONIC, ...)`）から取得する。
- セッションは `nowNs > last_seen_ns + timeout_ns` で期限切れと判定し、IPv6 側・IPv4 側の両マップから削除する。
- 動的 BIB は、有効なセッションから参照されておらず、`is_static == 0` で、かつ `nowNs > created_ns + GracePeriod` の場合に削除する。Static BIB は削除しない。
- BIB は IPv6 側・IPv4 側の対で削除される。ICMP のプロトコル番号 1/58 は相互に別名として扱われる。

### 3.3 RFC 7915: IP/ICMP Translation Algorithm

| 項目 | 実装状況 | 詳細 |
| --- | --- | --- |
| IPv6 → IPv4 ヘッダ変換 | 対応 | IPv6(40B) を IPv4(20B) に変換。`tos` は `copy_dscp` 有効時のみ IPv6 Traffic Class をコピー、Flow Label は 0。`id = 0`、DF ビットを設定（`0x4000`）、TTL = Hop Limit - 1、IPv4 ヘッダチェックサムを再計算 |
| IPv4 → IPv6 ヘッダ変換 | 対応 | IPv4 を IPv6 に変換。Traffic Class は `copy_dscp` 有効時のみ IPv4 TOS をコピー。Flow Label は 0、Hop Limit = TTL - 1。送信元は NAT64 プレフィックスに IPv4 を埋め込み、宛先はセッションの IPv6 送信元を使用 |
| TCP/UDP チェックサム更新 | 対応 | 疑似ヘッダの IPv6↔IPv4 差分とポート書き換え差分を `bpf_csum_diff` でインクリメンタル更新。UDP で結果が 0 になる場合は `0xffff` に補正 |
| ICMPv6 ↔ ICMPv4 変換 | 対応 | Echo Request/Reply は XDP 高速パスで型・コード・識別子・疑似ヘッダを更新。ICMP エラーは RingBuffer 経由で Go Slow Path が変換 |
| 埋め込みパケットを含む ICMP エラー | Slow Path 対応 | Slow Path で内側 IPv4/IPv6 ヘッダと L4 を変換し、BIB を検索してポート/識別子を書き換え、エラー種別・コード・MTU/ポインタを変換する。RFC 7915 に従い、内側パケットの TTL/Hop Limit は減算しない |
| MTU / Packet Too Big | 一部対応 | IPv6→IPv4 で変換後長が `ipv4_mtu` を超えると `drop_mtu` を加算し、ICMPv6 PTB を生成（MTU は `ipv4_mtu + 20`、最小 1280）。IPv4→IPv6 で `ipv6_mtu` を超えると `drop_mtu` を加算して破棄し、ICMPv4 Fragmentation Needed は生成しない |
| TTL / Time Exceeded | 一部対応 | IPv6 の Hop Limit <= 1 では ICMPv6 Time Exceeded を生成。IPv4 の TTL <= 1 では `drop_ttl` を加算して破棄し、ICMPv4 Time Exceeded は生成しない |
| 802.1Q VLAN 維持 | 対応 | Ethernet の単一 VLAN タグ（`ETH_P_8021Q`）を高速パス・Slow Path の両方で保持する。QinQ / 802.1ad は非対応 |
| ICMP エラー種別・コード変換 | Slow Path 対応 | ICMPv4 Type 3 の各 Code、Type 11、Type 12 を変換し、ICMPv6 Type 1/2/3/4 との対応付けを行う。Parameter Problem のポインタは IPv4/IPv6 ヘッダ位置の対応表で変換する。未対応の種別・コード・ポインタはエラーとしてログ出力し破棄 |
| IPv6 拡張ヘッダ | 非対応（Slow Path で破棄） | Hop-by-Hop / Routing / Destination Options は Slow Path に送出後、`ErrUnsupportedIPv6ExtHeader` として破棄。Fragment ヘッダは `ErrUnsupportedFragment` として破棄 |
| IPv4 オプション・フラグメント | 非対応（Slow Path で破棄） | IPv4 オプション（IHL > 5）は `IPV6_EXT_HDR` 理由で、IPv4 フラグメントは `IP_FRAGMENT` 理由で Slow Path に送出後、破棄 |

高速パスで生成する ICMPv6 エラー（Hop Limit 超過、Packet Too Big）は、実装上の制約により 8 バイトの ICMPv6 ヘッダのみで構成され、元パケットの埋め込み部分は含みません。IPv4 側の TTL 超過や IPv4→IPv6 の MTU 超過では ICMP エラーを生成しません。

### 3.4 eBPF/XDP の制約と代替手段

| 制約領域 | 採用した代替設計 | 実装上の詳細 |
| --- | --- | --- |
| 埋め込みパケットを含む ICMP エラー変換 | BPF RingBuffer 経由で Go ユーザ空間の Slow Path に送出し、RFC 7915 準拠の変換後に AF_PACKET で送信 | XDP は `nat64_slowpath_rb` に 16 バイトのヘッダと最大 1,522 バイトのフレームを書き込む。Go の `SlowPath.Run` が読み出し、`TranslateSlowPathPacket` で内側パケットの BIB 検索・アドレス/ポート/ICMP 型変換・チェックサム再計算を行い、`SOCK_RAW` の `AF_PACKET` ソケットで `v4_interface`/`v6_interface` の ifindex へ `sendto` する |
| IPv4 UDP チェックサム = 0 | Slow Path でパケット全体の IPv6 UDP チェックサムを再計算して送信 | XDP は `UDP_ZERO_CSUM` 理由でパケットを RingBuffer に送出。Go 側は IPv4 ヘッダと BIB v4 を参照し、送信元 IPv4 を NAT64 プレフィックスに埋め込み、宛先ポートを BIB の IPv6 ポートに書き換え、IPv6 疑似ヘッダを含むチェックサムをゼロから計算する。結果が 0 の場合は `0xffff` とする |
| セッション/BIB のタイマー期限切れ (GC) | BPF マップにタイムスタンプとタイムアウトを保持し、Go ユーザ空間 GC が `CLOCK_MONOTONIC` で定期回収 | BPF は BIB に `created_ns`、セッションに `last_seen_ns`/`timeout_ns` を保持。Go の GC は `gc_interval_sec` ごとに両セッションマップと両 BIB マップを走査し、期限切れを削除する。BPF 側でタイマーコールバックを実装しない |
| IPv4/IPv6 フラグメンテーション・複雑な IPv6 拡張ヘッダ・IPv4 オプション | Slow Path へ送出し、Go 側で未対応としてログ出力・破棄（制限事項） | IPv6 の Hop-by-Hop/Routing/Destination Options と Fragment、IPv4 のフラグメント（MF/オフセット）・オプション（IHL > 5）を RingBuffer に送る。Go の `TranslateSlowPathPacket` は `ErrUnsupportedIPv6ExtHeader` / `ErrUnsupportedFragment` を返し、`nat64 slowpath: drop ...` としてログ出力する。高速パスでは `XDP_DROP` し、`slowpath_sent` のみ加算する |
| 動的ポート割当の競合回避 | `BPF_NOEXIST` + カーソルプローブ方式 | `nat64_port_cursor` の値をアトミックにインクリメントし、プールアドレス選択とポート探索開始位置に使用する。まず送信元ポートが範囲内ならそのポートで `nat64_bib_v4` に `BPF_NOEXIST` 挿入を試み、失敗したら最大 32 個の候補ポートを順次プローブする。`BPF_NOEXIST` により他 CPU との競合を防ぎ、失敗時は `drop_port_exhausted` を加算する |

補足:

- `nat64_send_slowpath` は RingBuffer の予約に失敗した場合（バッファ満杯など）はパケットを記録せず、`slowpath_sent` も加算しません。
- Slow Path の送信先インターフェースは `v4_interface` / `v6_interface` の解決結果（`EgressV4` / `EgressV6`）です。未設定または解決できない場合、Go 側は送出できません。
- `--no-slowpath` を指定すると Slow Path の Go goroutine を起動しないため、RingBuffer に送出されたパケットは変換されず破棄されます。

---

## 4. ビルド方法と動作要件

### 4.1 動作要件

- **OS / カーネル**: Linux。eBPF/XDP、`BPF_MAP_TYPE_RINGBUF`（Linux 5.8 以降）、`bpf_fib_lookup`（Linux 4.18 以降）、`bpf_xdp_adjust_head` が必要です。リポジトリ全体の検証環境は Linux 5.14 以降を想定しています。
- **XDP モード**: 通常はドライバの native XDP を試みます。ドライバが対応しない場合は generic XDP にフォールバックします（詳細は[トラブルシューティング](#8-トラブルシューティング)参照）。
- **Clang / LLVM**: BPF バックエンド付きの `clang`。バージョン付き実行ファイルの場合は `CLANG=clang-18` のように指定します。
- **Go**: `go.mod` の指定により Go 1.25.0 以降。
- **ビルド依存パッケージ**（Debian/Ubuntu の例）: `clang`, `llvm`, `libbpf-dev`, `linux-libc-dev`, `build-essential`, `iproute2`
- **実行時権限**: BPF のロード、XDP アタッチ、AF_PACKET 送信には root 権限（または必要な capability）が必要です。

### 4.2 ビルド手順

```shell
sudo apt install clang llvm libbpf-dev linux-libc-dev build-essential iproute2
make gen-nat64
make build-nat64
```

- `make gen-nat64` は `go generate ./pkg/nat64` を実行し、`bpf2go` で `src/xdp_nat64.c` から `pkg/nat64/nat64_bpf.go` と `nat64_bpf.o` を生成します。`bpf2go` は `go.mod` の `tool` ディレクティブで固定されています。
- `make build-nat64` は `gen-nat64` に依存し、`./bin/xdp-nat64` をビルドします。`VERSION` は `git describe --always --dirty` から `-ldflags` で埋め込まれます。
- Makefile は Linux UAPI ヘッダ用に `$(CC) -print-multiarch` の結果を `BPF2GO_CFLAGS` に渡します。Clang を切り替える場合は次のように指定します。

```shell
make gen-nat64 CLANG=clang-18
make build-nat64 CLANG=clang-18
```

生成物やビルド結果は `bin/xdp-nat64` です。BPF オブジェクトを再生成せずに済むよう、ソース変更後は `make gen-nat64` を再実行してください。

---

## 5. 設定ファイルリファレンス

設定は JSON ファイルで指定し、`--config` で渡します。`examples/nat64.json` の `_comment` などアンダースコア始まりのキーは Go の `encoding/json` により無視されます（コメント用途）。未知のキーも無視されます。

`LoadConfig` は読み込み後に既定値を適用し、`Validate` で検証します。

### 5.1 全フィールド一覧

| フィールド | 型 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `prefix` | string | なし（必須） | NAT64 プレフィックス（IPv6 CIDR）。`/32`, `/40`, `/48`, `/56`, `/64`, `/96` のみ許可。IPv4-mapped IPv6 は不可。マスク済みに正規化される |
| `pool_addrs` | string[] | なし（必須） | 変換に使用する IPv4 プールアドレス。1〜64 個（`MaxPoolAddrs = 64`）。各要素は IPv4 アドレス文字列 |
| `port_min` | uint16 | `1024` | 動的ポート割り当て範囲の下限。0 を指定すると既定値 1024 が適用される。検証で 0 不可・`port_min <= port_max` を要求 |
| `port_max` | uint16 | `65535` | 動的ポート割り当て範囲の上限。0 を指定すると既定値 65535 が適用される |
| `ipv4_mtu` | uint16 | `1500` | IPv4 変換後の最大パケット長（IPv4 ヘッダ込み）。超過時は ICMPv6 PTB を生成。0 で既定値 1500 |
| `ipv6_mtu` | uint16 | `1500` | IPv6 変換後の最大パケット長（IPv6 ヘッダ込み）。超過時は `drop_mtu` で破棄。0 で既定値 1500 |
| `hairpin` | bool | `false` | Hairpinning（RFC 6146 section 3.8）を有効にする。宛先がプレフィックス内で抽出 IPv4 がプールアドレスの場合、IPv6→IPv6 変換を行う |
| `copy_dscp` | bool | `false` | IPv6 Traffic Class ↔ IPv4 TOS/DSCP のコピーを有効にする（高速パス・Slow Path 両方） |
| `eif` | bool | `false` | Endpoint-Independent Filtering を有効にする。true の場合、既存 BIB に一致する IPv4 パケットから新規セッションを作成できる。false の場合、既存セッションまたは Static BIB のみ |
| `use_fib` | bool | `false` | true の場合、変換後パケットのアドレス解決と出力インターフェース決定に `bpf_fib_lookup` を使用する。false の場合は設定した MAC とインターフェースインデックスで転送する |
| `test_tx` | bool | `false` | true の場合、変換後パケットの宛先/送信元 MAC を設定値で書き換え、`XDP_TX` で ingress インターフェースへ返す（テスト用） |
| `v4_interface` | string | `""` | IPv4 側インターフェース名。① `--device` 未指定時の ingress アタッチ先、② 静的 MAC モード時のリダイレクト先（`v4_ifindex`）、③ Slow Path の IPv4 送信先（`EgressV4`）として使用 |
| `v6_interface` | string | `""` | IPv6 側インターフェース名。① `--device` 未指定時の ingress アタッチ先、② 静的 MAC モード時のリダイレクト先（`v6_ifindex`）、③ Slow Path の IPv6 送信先（`EgressV6`）として使用 |
| `v4_src_mac` | string | `""` | IPv4 方向へ転送するときの送信元 MAC。空文字はゼロ MAC として扱われる。Slow Path では未設定時に元フレームの宛先 MAC をフォールバックに使用 |
| `v4_dst_mac` | string | `""` | IPv4 方向へ転送するときの宛先 MAC。Slow Path では未設定時に元フレームの送信元 MAC をフォールバックに使用 |
| `v6_src_mac` | string | `""` | IPv6 方向へ転送するときの送信元 MAC。Slow Path では未設定時に元フレームの宛先 MAC をフォールバックに使用 |
| `v6_dst_mac` | string | `""` | IPv6 方向へ転送するときの宛先 MAC。Slow Path では未設定時に元フレームの送信元 MAC をフォールバックに使用 |
| `gc_interval_sec` | int | `10` | GC の実行間隔（秒）。0 は既定値 10 秒に置き換わる。負の値は検証エラー。GC を無効化する設定項目はない |
| `static_bib` | object[] | `[]` | ロード時に両 BIB マップへ登録する Static BIB エントリ。最大 65,536 件（`MaxStaticBIB`） |

### 5.2 `static_bib` の各フィールド

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `proto` | string | `"tcp"`, `"udp"`, `"icmp"` のいずれか。`icmp` は内部でプロトコル番号 58（ICMPv6）に正規化される |
| `addr6` | string | バインドする IPv6 アドレス（IPv4-mapped IPv6 は不可） |
| `port6` | uint16 | IPv6 側ポート（ICMP では識別子として扱われる）。TCP/UDP では非 0 必須 |
| `addr4` | string | バインドする IPv4 アドレス（通常は `pool_addrs` のいずれか） |
| `port4` | uint16 | IPv4 側ポート。TCP/UDP では非 0 必須。ICMP では 0 も許可される |

Static BIB は `nat64_bib_v6` と `nat64_bib_v4` の両方に `is_static = 1` で登録され、GC による削除対象になりません。

### 5.3 設定例

[`examples/nat64.json`](../examples/nat64.json) は、Well-Known Prefix `64:ff9b::/96`、単一プールアドレス `198.51.100.1`、`use_fib: true`、TCP の Static BIB 1 件を含む例です。

```json
{
  "prefix": "64:ff9b::/96",
  "pool_addrs": ["198.51.100.1"],
  "port_min": 1024,
  "port_max": 65535,
  "ipv4_mtu": 1500,
  "ipv6_mtu": 1500,
  "hairpin": false,
  "copy_dscp": true,
  "eif": false,
  "use_fib": true,
  "test_tx": false,
  "v4_interface": "eth0",
  "v6_interface": "eth1",
  "v4_src_mac": "02:00:00:00:00:01",
  "v4_dst_mac": "02:00:00:00:00:02",
  "v6_src_mac": "02:00:00:00:01:01",
  "v6_dst_mac": "02:00:00:00:01:02",
  "gc_interval_sec": 10,
  "static_bib": [
    {
      "proto": "tcp",
      "addr6": "2001:db8:1::10",
      "port6": 8080,
      "addr4": "198.51.100.1",
      "port4": 8080
    }
  ]
}
```

---

## 6. 使い方・CLI リファレンス

### 6.1 起動例

```shell
sudo ./bin/xdp-nat64 --config examples/nat64.json
```

設定ファイルの `v4_interface` / `v6_interface` に書かれたインターフェースへアタッチし、GC と Slow Path を開始します。SIGINT / SIGTERM を受信すると、XDP リンクをデタッチして終了します。

明示的に ingress インターフェースを指定する例:

```shell
sudo ./bin/xdp-nat64 \
  --config /etc/xdp-nat64.json \
  --device eth0 \
  --device eth1 \
  --stats-interval 5
```

generic XDP を許可し、Slow Path を無効化し、統計ログを 1 秒間隔にする例:

```shell
sudo ./bin/xdp-nat64 \
  --config examples/nat64.json \
  --device v6dut --device v4dut \
  --generic \
  --no-slowpath \
  --stats-interval 1
```

### 6.2 CLI フラグ一覧

| フラグ | 型 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `--config <path>` | string | なし（必須） | NAT64 の JSON 設定ファイルパス。未指定はエラー |
| `--device <ifname>` | string slice（複数回指定可） | 設定の `v4_interface` と `v6_interface` | XDP をアタッチする ingress インターフェース。1 つ以上必要。重複指定はエラー。同じ名前のインターフェースが 2 回現れる場合もエラー。設定のインターフェースが同じ場合は 1 回だけ追加される |
| `--generic` | bool | false | generic XDP へのフォールバックを許可する。native（driver mode）アタッチが失敗した場合に generic mode を試す。`EOPNOTSUPP` の場合は指定なしでもフォールバックする |
| `--stats-interval <sec>` | int | `10` | `nat64_stats_map` を読み出してログ出力する間隔（秒）。`0` で定期ログを無効化。負の値はエラー |
| `--no-slowpath` | bool | false | Go の Slow Path トランスレータ/インジェクタを起動しない。RingBuffer に送出されたパケットは変換されない |
| `--help` | - | - | `urfave/cli` によるヘルプ表示 |
| `--version` | - | - | ビルド時に埋め込まれたバージョン表示 |

補足:

- 起動時に `rlimit.RemoveMemlock()` で memlock 制限を解除してから BPF オブジェクトをロードします。
- 設定は `LoadConfig` → `Validate` → `nat64.Load`（`ToBPF` で `nat64_cfg_map[0]` に書き込み、Static BIB を登録）の順に処理されます。
- `--device` を指定しない場合、`v4_interface` と `v6_interface` が ingress デバイスとして使われます。どちらも空なら起動エラーになります。
- 起動ログの例: `xdp-nat64 attached to [eth0 eth1]`

### 6.3 統計出力の見方

`--stats-interval` ごとに次の形式でログ出力されます。

```text
nat64 stats: rx_v6=0 rx_v4=0 tx_v4=0 tx_v6=0 drop_malformed=0 drop_no_bib=0 drop_no_session=0 drop_port_exhausted=0 drop_mtu=0 drop_ttl=0 pass_non_nat64=0 slowpath_sent=0 hairpin_pkts=0 icmp_err_gen=0
```

`nat64_stats_map` は `PERCPU_ARRAY` で、`nat64.ReadStats` が全 CPU の値を合計して表示します。

| カウンター | 意味 |
| --- | --- |
| `rx_v6` | L2/バージョン検証を通過した IPv6 パケット数（プレフィックス一致判定前） |
| `rx_v4` | L2/バージョン/IHL 検証を通過した IPv4 パケット数（プール宛先判定前） |
| `tx_v4` | IPv4 側へ転送されたパケット数（`XDP_TX` またはリダイレクト。`XDP_PASS` になった場合は加算されない） |
| `tx_v6` | IPv6 側へ転送されたパケット数（Hairpin を含む。`XDP_PASS` の場合は加算されない） |
| `drop_malformed` | 不正・短すぎるフレーム/ヘッダ、未対応プロトコル、プレフィックス内送信元（ループ防止）、`adjust_head` 失敗など |
| `drop_no_bib` | IPv4 受信時に BIB が見つからない、または Hairpin の宛先 BIB が見つからない |
| `drop_no_session` | IPv6 側セッション作成失敗、または IPv4 側で動的 BIB はあるが EIF 無効かつ既存セッションなし |
| `drop_port_exhausted` | プール未設定/不正、またはポート候補 32 個の挿入がすべて失敗 |
| `drop_mtu` | `ipv4_mtu` / `ipv6_mtu` 超過による破棄 |
| `drop_ttl` | IPv6 Hop Limit <= 1 または IPv4 TTL <= 1 による破棄 |
| `pass_non_nat64` | NAT64 対象外として `XDP_PASS` したパケット（非対象 EtherType、プレフィックス外 IPv6、プール外 IPv4） |
| `slowpath_sent` | RingBuffer への Slow Path 送出登録に成功したパケット数 |
| `hairpin_pkts` | Hairpin 変換されたパケット数 |
| `icmp_err_gen` | XDP 高速パスで生成した ICMPv6 エラー（Time Exceeded / Packet Too Big）の数 |

Slow Path 側の未対応パケット破棄や送信エラーは BPF 統計ではなく、Go の標準ログ（`nat64 slowpath: ...`）に出力されます。GC が期限切れエントリを削除した場合も、削除件数がログに出力されます。

---

## 7. テスト方法

### 7.1 ユニットテスト

root 権限なしで実行できるパッケージテストは次のコマンドです。

```shell
go test ./pkg/nat64
```

Makefile の専用ターゲットも利用できます。

```shell
make test-nat64
```

`make test-nat64` は `make gen-nat64` の後に `go test -race ./pkg/nat64/... ./cmd/xdp-nat64/...` を実行します。

ユニットテストの対象として適している純 Go の機能は次のとおりです。

- `Config.Validate` / `Config.ToBPF` の設定検証と既定値適用
- `ExtractIPv4` / `EmbedIPv4` による RFC 6052 の各プレフィックス長のアドレス変換
- `GC.RunOnce` と `sessionExpired` / `bibExpired` の期限判定（マップをモックまたは実 BPF マップで検証する場合は権限に注意）
- `TranslateSlowPathPacket` による ICMP エラー変換、UDP チェックサム 0 変換、未対応理由のエラー返却

### 7.2 BPF_PROG_TEST_RUN による統合テスト

XDP プログラム単体の動作確認には、カーネルの `BPF_PROG_TEST_RUN`（cilium/ebpf では `Program.Test`）を利用できます。実際にネットワークインターフェースへアタッチせずに、入力フレームと期待する戻り値・出力フレームを検証できます。

前提と手順の例:

1. `make gen-nat64` で BPF オブジェクトと Go バインディングを生成する。
2. `Config` を設定して `nat64.Load(cfg)` でオブジェクトをロードし、必要なマップ（`nat64_cfg_map`、BIB、Static BIB）を初期化する。
3. `BPF_PROG_TEST_RUN` を実行する。XDP のテスト実行には root 権限または `CAP_BPF` 等の権限が必要で、カーネルが XDP のテスト実行に対応している必要がある。`ingress_ifindex` を指定する場合はコンテキストにセットする。
4. 入力として Ethernet + IPv6/UDP（または TCP/ICMPv6）フレームを渡し、戻り値（`XDP_TX`, `XDP_DROP`, `XDP_PASS`）と `data_out` を検証する。IPv6→IPv4 の変換、IPv4→IPv6 の変換、チェックサム、BIB/セッションの生成、MTU/フラグメントの分岐などを確認できる。
5. `nat64_slowpath_rb` にレコードが入るケース（ICMP エラー、UDP checksum 0、フラグメント/拡張ヘッダ）では、テスト実行後に RingBuffer を読み出し、`reason` とパケット内容を確認する。

疎通を伴う検証は次の veth 手順で行います。

### 7.3 veth を使った実践的な検証手順

ここでは 3 つのネットワーク名前空間（IPv6 クライアント、NAT64 実行ノード、IPv4 サーバ）を作成して、ICMP Echo と UDP の変換を確認します。veth では native XDP が制限される場合があるため、`--generic` を指定します。

```shell
# 名前空間の作成
sudo ip netns add nat64-v6
sudo ip netns add nat64-dut
sudo ip netns add nat64-v4

# veth ペアの作成と配置
sudo ip link add v6dut type veth peer name v6peer
sudo ip link set v6dut netns nat64-dut
sudo ip link set v6peer netns nat64-v6

sudo ip link add v4dut type veth peer name v4peer
sudo ip link set v4dut netns nat64-dut
sudo ip link set v4peer netns nat64-v4

# リンク有効化
sudo ip netns exec nat64-v6 ip link set lo up
sudo ip netns exec nat64-v6 ip link set v6peer up
sudo ip netns exec nat64-dut ip link set lo up
sudo ip netns exec nat64-dut ip link set v6dut up
sudo ip netns exec nat64-dut ip link set v4dut up
sudo ip netns exec nat64-v4 ip link set lo up
sudo ip netns exec nat64-v4 ip link set v4peer up

# アドレス設定
sudo ip netns exec nat64-v6 ip addr add fd00:64::2/64 dev v6peer
sudo ip netns exec nat64-v6 ip -6 route add 64:ff9b::/96 via fd00:64::1

sudo ip netns exec nat64-dut ip addr add fd00:64::1/64 dev v6dut
# プールアドレスを DUT 側 IPv4 インターフェースに持たせる。
# これにより IPv4 サーバからの戻りパケットで ARP 応答ができ、
# bpf_fib_lookup のルートも成立する。
sudo ip netns exec nat64-dut ip addr add 192.0.2.1/24 dev v4dut

sudo ip netns exec nat64-v4 ip addr add 192.0.2.2/24 dev v4peer
sudo ip netns exec nat64-v4 ip route add default via 192.0.2.1
```

DUT 用の設定ファイル（例: `/tmp/nat64-dut.json`）を作成します。

```json
{
  "prefix": "64:ff9b::/96",
  "pool_addrs": ["192.0.2.1"],
  "port_min": 1024,
  "port_max": 65535,
  "ipv4_mtu": 1500,
  "ipv6_mtu": 1500,
  "hairpin": false,
  "copy_dscp": false,
  "eif": false,
  "use_fib": true,
  "test_tx": false,
  "v4_interface": "v4dut",
  "v6_interface": "v6dut",
  "gc_interval_sec": 2
}
```

DUT 名前空間で `xdp-nat64` を起動します（設定ファイルのパスは名前空間内から見える場所に置く）。

```shell
sudo ip netns exec nat64-dut ./bin/xdp-nat64 \
  --config /tmp/nat64-dut.json \
  --generic \
  --stats-interval 1
```

別ターミナルで IPv6 クライアントから IPv4 サーバのアドレスを埋め込んだ宛先へ ping を送ります。IPv4 側カーネルが Echo Reply を返すため、NAT64 の双方向変換を確認できます。

```shell
sudo ip netns exec nat64-v6 ping -6 -c 3 64:ff9b::192.0.2.2
```

期待される結果:

- IPv6 側の ping が成功する。
- DUT のログに `rx_v6`, `tx_v4`, `rx_v4`, `tx_v6` が増加する。
- `drop_no_bib`, `drop_no_session`, `drop_malformed` などのエラーカウンタが増えない。

UDP の確認例:

```shell
# IPv4 サーバ側で UDP を受信
sudo ip netns exec nat64-v4 nc -4 -u -l 5353 &
# IPv6 クライアント側から送信
echo "hello nat64" | sudo ip netns exec nat64-v6 nc -6 -u -w 1 64:ff9b::192.0.2.2 5353
```

ICMP エラーや UDP checksum 0 の Slow Path を確認するには、`--no-slowpath` を付けずに起動し、`nat64_slowpath_rb` に入る条件（ICMPv4/v6 エラー、IPv4 UDP checksum 0 など）を意図的に発生させ、ログに `nat64 slowpath: drop ...` が出ないこと、または期待どおりの変換結果が得られることを確認します。Slow Path の送信先が正しいかは `v4_interface` / `v6_interface` の設定も確認してください。

後片付け:

```shell
sudo ip netns del nat64-v6
sudo ip netns del nat64-dut
sudo ip netns del nat64-v4
```

---

## 8. トラブルシューティング

### 8.1 XDP driver mode と `--generic`

- `Objects.Attach` はまず全インターフェースに native XDP（`link.XDPDriverMode`）でアタッチを試みます。
- native アタッチが失敗した場合、`--generic` が指定されていれば generic XDP（`link.XDPGenericMode`）で再試行します。
- `--generic` が指定されていなくても、エラーが `EOPNOTSUPP` の場合に限り generic XDP に自動フォールバックします。それ以外のエラー（権限不足、インターフェース不存在など）では、`--generic` がない限り起動に失敗します。
- veth やドライバが native XDP に対応しない環境では `--generic` を使用してください。generic XDP はカーネルの skb 経路で実行されるため native XDP より性能は劣りますが、動作検証には便利です。
- アタッチ状況は `ip link show <interface>` の `xdp` 表示や `bpftool` で確認できます。エラー時はインターフェース名が正しいか、必要な権限（root など）があるかを確認してください。
- `v4_interface` / `v6_interface` と `--device` の関係にも注意してください。`--device` は XDP の ingress アタッチ先、`v4_interface` / `v6_interface` は主に転送先および Slow Path の送信先です。Slow Path を使う場合、これらが存在しない名前だと `NewSlowPath` がエラーを返します。

### 8.2 FIB ルックアップ失敗時

`use_fib: true` の場合、`nat64_forward_v4` / `nat64_forward_v6` は `bpf_fib_lookup` を呼び出し、成功時のみ宛先/送信元 MAC を設定して `bpf_redirect` します。失敗時（例: `BPF_FIB_LKUP_RET_NO_NEIGH` やルートなしなど）はパケットを破棄せず `XDP_PASS` でカーネルスタックに渡します。

確認ポイント:

- 転送先インターフェースに正しい経路があるか（`ip route get <dst>`、IPv6 は `ip -6 route get <dst>`）。DUT 名前空間内で、変換後の送信元アドレス（IPv4 は BIB/プールアドレス、IPv6 はプレフィックス埋め込み）と宛先アドレスに対する経路が存在する必要があります。
- ネイバー（ARP/NDP）が解決済みか、または解決要求が可能か。ネイバー未解決時に `bpf_fib_lookup` が失敗して `XDP_PASS` になった場合、カーネル側の転送が有効でないとパケットが落ちることがあります。必要に応じて `net.ipv4.ip_forward=1` / `net.ipv6.conf.all.forwarding=1` を確認してください。
- `use_fib: false` の場合は、`v4_dst_mac` / `v6_dst_mac` などの静的 MAC と `v4_interface` / `v6_interface` が正しく設定されているか確認してください。`bpf_redirect` の代わりに `v4_ifindex` / `v6_ifindex` へのリダイレクト、または同一インターフェースなら `XDP_TX` が使われます。
- 統計で `tx_v4` / `tx_v6` が増えていないのに `rx_*` が増えている場合は、`XDP_PASS` になっている可能性があります。`use_fib` の設定と経路・ネイバー状態を確認してください。

### 8.3 統計カウンターの読み方

- 統計は `nat64_stats_map`（`PERCPU_ARRAY`）を全 CPU 分合計した値です。CPU ごとの偏りではなく合計値がログに出ます。
- まず `rx_v6` / `rx_v4` が増えているかで XDP にパケットが到達しているか確認します。`pass_non_nat64` が増える場合は、宛先が NAT64 プレフィックス（IPv6）または `pool_addrs`（IPv4）に一致していません。
- IPv6→IPv4 が動かない場合は `drop_ttl`, `drop_mtu`, `drop_no_bib`, `drop_port_exhausted`, `drop_no_session`, `drop_malformed` を確認します。逆方向（IPv4→IPv6）が動かない場合は、既存セッションがあるか、`eif` が有効か、Static BIB があるかを確認します。EIF 無効時は動的 BIB だけでは IPv4 側から新規セッションを作れず `drop_no_session` になります。
- フラグメント、IPv6 拡張ヘッダ、IPv4 オプション、ICMP エラー、UDP checksum 0 を送った場合は `slowpath_sent` が増えます。Slow Path が有効なら Go ログを確認し、`--no-slowpath` の場合は変換されないことを認識してください。
- `drop_malformed` は単なる不正パケット以外に、NAT64 プレフィックス内の送信元（ループ防止）や未対応 L4 プロトコルでも増えます。
- 統計ログは `--stats-interval 0` で無効化できます。その場合はログにカウンターが出ないため、必要なら `--stats-interval` を短くして再起動してください。
