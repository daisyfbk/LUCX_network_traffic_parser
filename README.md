# LUCX: LUCID network traffic parser eXtended

LUCX is a network traffic parser for machine learning (ML) and network intrusion detection research. An extension of the [LUCID dataset parser](https://github.com/doriguzzi/lucid-ddos), it extracts features from recorded PCAP files and supports live traffic processing through its Python API.

LUCX groups IPv4 packets into bidirectional flows and time windows, providing two representations of network traffic:

- **Packet-level:** fixed-size arrays preserving individual packet features.
- **Statistical:** vectors summarising packet features within each time window.
- Optional TLS-specific features, binary or multiclass labelling, and HDF5 dataset export.

The [example NIDS notebook](./NIDS.ipynb) demonstrates training and evaluating convolutional neural networks (CNNs) and multilayer perceptrons (MLPs) with these representations.

## Contents

- [LUCX: LUCID network traffic parser eXtended](#lucx-lucid-network-traffic-parser-extended)
	- [Contents](#contents)
	- [Installation](#installation)
		- [Core dependencies](#core-dependencies)
		- [Optional NIDS notebook dependencies](#optional-nids-notebook-dependencies)
	- [Quick start](#quick-start)
	- [Traffic feature representations](#traffic-feature-representations)
		- [Packet-level features](#packet-level-features)
		- [Statistical features](#statistical-features)
	- [Supported datasets and labelling](#supported-datasets-and-labelling)
	- [Traffic preprocessing](#traffic-preprocessing)
		- [First step: PCAP to intermediate data](#first-step-pcap-to-intermediate-data)
		- [Second step: intermediate data to HDF5](#second-step-intermediate-data-to-hdf5)
			- [Dataset splitting](#dataset-splitting)
		- [Command-line options](#command-line-options)
		- [TLS-specific features](#tls-specific-features)
	- [Output formats](#output-formats)
	- [Example NIDS notebook](#example-nids-notebook)
	- [Limitations and reproducibility](#limitations-and-reproducibility)
	- [Citation](#citation)
	- [License](#license)
	- [Appendix: traffic flow features](#appendix-traffic-flow-features)

## Installation

The reference environment uses Python 3.13.5 and TShark 4.6.9. The parser is intended for TShark 4.4.9 or later; other Python and dependency versions may also work.

### Core dependencies

Use an existing Python environment or create an isolated environment with [Miniconda](https://www.anaconda.com/docs/getting-started/miniconda/main). Choose the installer appropriate for your operating system and CPU architecture (including Apple Silicon on macOS).

```bash
conda create -n python313 python=3.13.5
conda activate python313
python -m pip install -r requirements.txt
```

Alternatively, install the core packages directly:

```bash
python -m pip install numpy scikit-learn h5py pyshark
```

PyShark relies on TShark, which must be installed separately and discoverable by PyShark.

- **Ubuntu/Debian:** `sudo apt install tshark` (check that the installed version meets the stated requirement).
- **macOS:** install [Wireshark](https://www.wireshark.org/download.html), including its command-line tools, or make TShark available on your PATH.
- **Windows:** use [Windows Subsystem for Linux](https://learn.microsoft.com/en-us/windows/wsl/install) (`wsl.exe --install`), then follow the Linux instructions.

Verify the installation:

```bash
tshark --version
python lucx_network_traffic_parser.py --help
```

### Optional NIDS notebook dependencies

```bash
python -m pip install -r requirements-notebook.txt
jupyter notebook NIDS.ipynb
```

The notebook requires TensorFlow, SciKeras, SciPy, Matplotlib and nest_asyncio in addition to the core packages. TensorFlow availability depends on the platform and Python version.

## Quick start

Run these commands from the repository root. The example uses a fresh output directory to avoid mixing generated datasets with existing intermediate files.

**1. Extract features from the included PCAPs:**

```bash
mkdir -p output/packet output/statistical
python lucx_network_traffic_parser.py --dataset_type DOS2019 \
    --dataset_folder ./sample_dataset/ --output_folder ./output/
```

**2. Generate packet-level datasets:**

```bash
python lucx_network_traffic_parser.py \
    --preprocess_file ./output/10t-10n-DOS2019-preprocess.data \
    --output_folder ./output/packet/ --split train-val-test
```

**3. Generate statistical datasets from the same intermediate file:**

```bash
python lucx_network_traffic_parser.py \
    --preprocess_file ./output/10t-10n-DOS2019-preprocess.data \
    --output_folder ./output/statistical/ --split train-val-test --flatten
```

Both exports use binary integer labels and omit optional TLS-specific features by default. Use matching `--enable_tls` settings in both stages to include them. The `tls` protocol indicator itself is present even when TLS-specific features are disabled.

## Traffic feature representations
LUCX considers bidirectional network traffic flows, defined as groups of packets that share the same 5‑tuple identifier or its transposed 5‑tuple. The 5‑tuple is a common way to uniquely characterise a communication stream in IP networks, and it consists of:
- Source IP address
- Destination IP address
- Source port number
- Destination port number
- Transport protocol (e.g., TCP, UDP)

When packets have identical values for these five fields, they are considered part of the same flow. The concept of a transposed 5‑tuple accounts for bidirectional communication: if the source and destination addresses/ports are swapped but the protocol remains the same, the packets are still considered part of the same flow. This ensures that both directions of a conversation (client → server and server → client) are grouped together.

**Example**: 
Suppose a client at IP 192.168.1.10 sends a TCP request to a web server at IP 203.0.113.5 on port 80. The client uses source port 54321.
- Forward direction (client → server):
	- Source IP: 192.168.1.10
	- Destination IP: 203.0.113.5
	- Source port: 54321
	- Destination port: 80
	- Protocol: TCP
- Reverse direction (server → client):
	- Source IP: 203.0.113.5
	- Destination IP: 192.168.1.10
	- Source port: 80
	- Destination port: 54321
	- Protocol: TCP

Both sets of packets belong to the same traffic flow because the reverse direction matches the transposed 5‑tuple of the forward direction.
Within each capture, LUCX splits each traffic flow extracted from network traffic traces of a dataset (or the incoming network traffic) into sub‑flows based on time windows. This segmentation simulates real‑world scenarios in which traffic is collected within time windows and then forwarded to a classifier for analysis. By doing so, the system mirrors the operational practices of intrusion detection systems (IDS), which often rely on time‑bounded packet aggregation to identify short‑term behaviours and detect attacks.

After the packets are grouped into flows and the flows are further split into sub‑flows, LUCX converts the sub‑flows into samples that can be used to train, validate, and test ML‑based classifiers. There are two possible output formats: arrays (as in LUCID) or vectors. The first format preserves the features extracted directly from packets, while the second produces statistical representations of the packet‑level features.
These two operational modes are referred to as **packet‑level** features and **statistical** features, respectively.

### Packet-level features
This follows the same format as the original LUCID dataset parser, which converts a sub‑flow into an array where each column represents a packet‑level feature (e.g., timestamp, packet length, TCP SYN flag, ICMP type), and each row corresponds to a packet in capture order. Although the structure remains the same, the number of columns has been increased by introducing additional features or by expanding existing features into binary representations (e.g., IP and TCP flags).
The first row contains the first retained packet of the sub-flow within a time window. The first column is the relative packet timestamp: the earliest timestamp in each sub-flow is subtracted from all packet timestamps. For chronologically ordered packets, the first timestamp is therefore zero. This approach avoids using absolute values for packet arrival times and preserves the relative timing patterns of packets belonging to the same sub‑flow.

| timestamp | packet_length | IP_ttl | IP_flags_df | ... | ICMP_code |
|-----------|---------------|--------|-------------|-----|-----------|
| 0         | 64            | 128    | 0           | ... | 0         |
| 1.2       | 128           | 64     | 1           | ... | 8         |
| ...       | ...           | ...    | ...         | ... | ...       |
| 0         | 0             | 0      | 0           | ... | 0         |
| 0         | 0             | 0      | 0           | ... | 0         |


For each sample, the current number of features is 79 with TLS-specific feature extraction enabled, or 33 without it. The full list of features is available in the [Appendix](#appendix-traffic-flow-features) at the end of this README.
Like in LUCID, LUCX collects a configurable pre-defined number of packets for each sub-flow. This number can be configured through the command-line option ```--packets_per_flow ``` described below. Packets exceeding this number are discarded, while sub-flows with a number of packets smaller than ```--packets_per_flow ``` are zero-padded, as shown in the example above.
### Statistical features
The statistical version of the features consists of a vector representation of traffic sub‑flows, where each sub‑flow is represented as a vector of statistical features collected within a time window. For example, the first feature is the average inter‑arrival time between packets of the same sub‑flow, while the second feature is the average packet length, and so on.

| IAT (mean) | packet_length (mean) | IP_ttl (mean)| IP_flags_df (count)| ... | ICMP_code (mean)| Nr. of Packets |
|-----------|---------------|--------|-------------|-----|-----------|-----|
| 0.01         | 130            | 102.5    | 2           | ... | 3         | 5   |

The number of elements in the vector is equal to the number of columns in the array of the packet‑level representation, plus one additional feature appended at the end of the vector: the number of packets in the sub‑flow. In the packet‑level representation, this is an implicit feature that can be derived from the number of non‑padded rows in the array. The full list of features is available in the [Appendix](#appendix-traffic-flow-features) at the end of this README.

In this representation, the option ```--packets_per_flow``` specifies how many packets to collect for each sub‑flow within a time window when computing the statistics.

For a sub-flow containing only one packet, the mean inter-arrival time is defined as zero. Statistics are computed before padding, over the retained packets only.

## Supported datasets and labelling

The built-in label mappings support selected DDoS scenarios from the [Canadian Institute for Cybersecurity datasets](https://www.unb.ca/cic/datasets/index.html):

| Dataset option | Dataset | Malicious classes |
|---|---|---|
| `DOS2017` | CIC-IDS2017 | LOIC |
| `DOS2018` | CSE-CIC-IDS2018 | HOIC |
| `DOS2019` | CIC-DDoS2019 | DNS, LDAP, MSSQL, NetBIOS, NTP, Portmap, SNMP, SSDP, SYN, TFTP, UDP, UDPLag, WebDDoS |

Labelling is based on predefined attacker/victim IP address pairs, in either direction, in `DDOS_ATTACK_SPECS`. Matching pairs are labelled as malicious; other pairs are labelled as benign. For malicious flows, the attack class is taken from the first hyphen-separated token of the PCAP filename (e.g., `udplag-chunk.pcap`). Use lowercase class names and the correct dataset mapping. An unrecognised malicious class raises an error in the worker.

These mappings are specific to the selected captures and do not constitute general-purpose ground truth for arbitrary traffic. Adapt the mappings and class definitions before using new datasets.

## Traffic preprocessing

### First step: PCAP to intermediate data

The parser processes the `*.pcap` files in the specified directory in parallel. Each worker extracts packet features, groups packets by bidirectional five-tuple and time window, and assigns one-hot labels. Only the first `K` packets per sub-flow are retained, where `K` is controlled by `--packets_per_flow`.

For example, a 10-second time window and a limit of 10 packets generate `10t-10n-DOS2019-preprocess.data`. The filename encodes the preprocessing parameters and dataset type; keep this naming convention when merging intermediate files. Intermediate files use Python pickle: only load files from trusted sources.

### Second step: intermediate data to HDF5

Load one or more compatible intermediate files using `--preprocess_file`, or all `*.data` files in a directory using `--preprocess_folder`. The inputs must agree on dataset type, time window, maximum packets per sub-flow and TLS feature configuration.

The export converts labels into the requested representation and always includes the full dataset, without balancing or shuffling. Unless `--split full` is selected, it also balances the data across non-empty classes and generates the requested partitions.

By default, the features are normalised using nominal minimum and maximum values. For packet-level arrays, zero-padding is applied after normalisation. For statistical vectors, the statistics are computed directly from the unpadded intermediate arrays.

#### Dataset splitting

| Output file suffix | `train-val-test` (default) | `train-val` | `full` |
|---|:---:|:---:|:---:|
| `dataset-full.hdf5` | ✓ | ✓ | ✓ |
| `dataset-train.hdf5` | ✓ | ✓ | — |
| `dataset-val.hdf5` | ✓ | ✓ | — |
| `dataset-test.hdf5` | ✓ | — | — |

With `TRAIN_SIZE = 0.90`, the nominal proportions of the balanced data are 81% training, 9% validation and 10% testing for the default strategy, and 90% training and 10% validation for `train-val`. Actual proportions depend on the number of fragments per flow entry.

The full dataset contains all retained samples before balancing and partitioning. It is not an independent test set. Use separate output directories for different configurations or check for stale output files.

### Command-line options

| Option | Description | Default |
|---|---|---|
| `-d`, `--dataset_folder` | Directory containing PCAP files | — |
| `-t`, `--dataset_type` | Dataset mapping: DOS2017, DOS2018 or DOS2019; required with `--dataset_folder` | — |
| `-f`, `--traffic_type` | Traffic to retain: all, benign or ddos | all |
| `-m`, `--max_flows` | Keep the first N matching bidirectional flows per PCAP. | 0 (unlimited) |
| `-n`, `--packets_per_flow` | Maximum packets per sub-flow; positive integer | 10 |
| `-w`, `--time_window` | Time window in seconds; positive integer | 10 |
| `-o`, `--output_folder` | Existing output directory | Input directory |
| `-p`, `--preprocess_folder` | Directory containing intermediate files | — |
| `--preprocess_file` | One or more intermediate file paths | — |
| `-s`, `--samples` | Positive target number of fragments per non-empty class during balancing; may be exceeded to preserve complete flow entries; ignored in full mode | No explicit limit |
| `-mc`, `--multiclass` | 0: binary integers; 1: multiclass integers; 2: multiclass one-hot | 0 |
| `--binary` | Collapse attack classes when using integer or one-hot labels | Off |
| `--flatten` | Export statistical vectors rather than packet-level arrays | Off |
| `--dont_normalize` | Skip feature normalisation | Off |
| `--enable_tls` | Include TLS-specific features; keep consistent across both stages | Off |
| `--parser` | PCAP parser (only pyshark is supported) | pyshark |
| `--split` | train-val-test, train-val or full | train-val-test |
| `--no_split` | Alias for `--split full`; mutually exclusive with `--split` | Off |

The flow limit must be non-negative. Use `--help` for the CLI reference.

### TLS-specific features

Enabling `--enable_tls` adds 45 categorical indicators and one numerical feature (TLS record length), for a total of 46 additional features. The categorical fields are represented by binary presence indicators over predefined vocabularies, and their statistical counterparts count packets in which each value is observed. TLS extraction increases processing time and memory usage.

## Output formats

Each HDF5 file contains two datasets:

- `set_x`: input features.
- `set_y`: corresponding labels.

| Feature representation | Without optional TLS | With optional TLS |
|---|---|---|
| Packet-level | `(N, K, 33)` | `(N, K, 79)` |
| Statistical | `(N, 34)` | `(N, 80)` |

Here, `N` is the number of sub-flows and `K` is the maximum number of packets per sub-flow. Integer labels have shape `(N,)`; one-hot labels have shape `(N, C)`, where `C` is the number of classes (2 for binary one-hot encoding).

Load an exported dataset using the provided utility:

```python
from util_functions import load_dataset, get_feature_names

X, y = load_dataset("./output/statistical/10t-10n-DOS2019-dataset-train.hdf5")
names = get_feature_names(flatten=True, enable_tls=False)
print(X.shape, y.shape)
assert X.shape[-1] == len(names)
```

The parser prints a summary of flow and fragment counts, class counts, exported dataset sizes, packet counts before padding or normalisation, and command options. The summaries are appended to `history.log`. When splitting is enabled, the class counts refer to the balanced data; otherwise they refer to the full dataset.

## Example NIDS notebook

The [NIDS notebook](./NIDS.ipynb) includes a CNN for packet-level representations and an MLP for statistical representations. Install the optional notebook dependencies first. Adjust dataset paths and model settings to match the exported representation, TLS configuration and label encoding.

## Limitations and reproducibility

- The parser currently extracts IPv4 features, not IPv6 or standalone ARP traffic. TLS feature availability depends on what TShark can dissect; multiple occurrences of a TLS field in a packet currently yield only the first value.
- Partitioning is random, not stratified. All fragments of an individual flow entry stay together, but identical bidirectional five-tuples in different PCAP files or intermediate inputs may be assigned to different partitions. For capture-level or temporal evaluation, separate captures before preprocessing.
- Balancing happens before splitting, and retains entire flow entries; therefore the resulting partitions may not have equal class representation. Small datasets may fail to produce non-empty partitions.
- The full export overlaps the training, validation and test partitions. Do not use it as an independent evaluation set for a model trained on those partitions.
- Normalisation uses nominal bounds without clipping; values outside those bounds can produce values outside [0, 1].
- The intermediate filename stores the time window as an integer, so use whole-second windows to avoid losing fractional precision in the export stage.
- Output filenames do not distinguish TLS, label, normalisation or statistical configurations. Use separate directories to avoid overwriting or inadvertently reusing old outputs.
- Preprocessing and export can be memory-intensive. Record input capture identities, parser and dependency versions, configuration and random seed (`SEED` in `util_functions.py`) for reproducibility. The default seed is 1; input ordering can also affect results.

## Citation

If you are using LUCX's code for scientific research, please cite the related paper in your manuscript as follows:

*Doriguzzi-Corin, Roberto, Silvio Cretti, Petr Sabel, and Silvio Ranise. "Federated Learning in the Wild: A Comparative Study for Cybersecurity under Non-IID and Unbalanced Settings." arXiv preprint arXiv:2509.17836 (2026).*

## License

The code is released under the Apache License, Version 2.0.

## Appendix: traffic flow features
The following table presents the complete set of features extracted by LUCX, with a brief description of each feature in both packet-level and statistical representations.
The term "Indicator" for packet‑level features refers to a value of 0 or 1 that specifies whether a categorical feature is present in the packet.
The term "Count" for statistical features refers to the number of packets in which a given categorical feature was observed.

TLS identifiers follow the [IANA TLS parameter registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml). The indices below refer to the TLS-enabled statistical schema. For packet-level data, omit the final `Packets` feature; without optional TLS, omit rows 30–75 and shift subsequent indices accordingly. Descriptions refer to raw features before normalisation, and non-applicable protocol fields are zero-filled.



| # | Feature | Packet-level features | Statistical features |
|---|---------|-----------------------|----------------------|
| 0 | `timestamp` | Relative packet timestamp (seconds; zero for the first packet) | Mean inter-arrival time (seconds) |
| 1 | `packet_length` | IPv4 total packet length in bytes | Mean IPv4 packet length in bytes |
| 2 | `IP_ttl` | IPv4 Time-To-Live value | Average IPv4 Time-To-Live value |
| 3 | `IP_flags_df` | Indicator of “Don't Fragment” flag | “Don't Fragment” flag occurrence count |
| 4 | `IP_flags_mf` | Indicator of “More Fragments” flag | “More Fragments” flag occurrence count |
| 5 | `IP_flags_rb` | Indicator of “Reserved Bit” flag | “Reserved Bit” flag occurrence count |
| 6 | `IP_frag_off` | IPv4 fragmentation offset | Mean IPv4 fragmentation offset |
| 7 | `protocols_arp` | Indicator for ARP protocol packets | Count for ARP protocol packets |
| 8 | `protocols_data` | Indicator for data-type packets without higher-layer parsing | Count for data-type packets without higher-layer parsing |
| 9 | `protocols_dns` | Indicator for DNS packets | Count for DNS packets |
| 10 | `protocols_ftp` | Indicator for FTP packets | Count for FTP packets |
| 11 | `protocols_http` | Indicator for HTTP packets | Count for HTTP packets |
| 12 | `protocols_icmp` | Indicator for ICMP packets | Count for ICMP packets |
| 13 | `protocols_ip` | Indicator for generic IP packets | Count for generic IP packets |
| 14 | `protocols_ssdp` | Indicator for SSDP service discovery packets | Count for SSDP service discovery packets |
| 15 | `protocols_ssl` | Indicator for SSL protocol packets | Count for SSL protocol packets |
| 16 | `protocols_telnet` | Indicator for Telnet protocol packets | Count for Telnet protocol packets |
| 17 | `protocols_tcp` | Indicator for TCP packets | Count for TCP packets |
| 18 | `protocols_tls` | Indicator for TLS packets | Count for TLS packets |
| 19 | `protocols_udp` | Indicator for UDP packets | Count for UDP packets |
| 20 | `TCP_length` | TCP payload length in bytes | Mean TCP payload length in bytes |
| 21 | `TCP_flags_ack` | ACK flag indicator | ACK flag count |
| 22 | `TCP_flags_cwr` | CWR flag indicator | CWR flag count |
| 23 | `TCP_flags_ece` | ECE flag indicator | ECE flag count |
| 24 | `TCP_flags_fin` | FIN flag indicator | FIN flag count |
| 25 | `TCP_flags_push` | PSH flag indicator | PSH flag count |
| 26 | `TCP_flags_reset` | RST flag indicator | RST flag count |
| 27 | `TCP_flags_syn` | SYN flag indicator | SYN flag count |
| 28 | `TCP_flags_urg` | URG flag indicator | URG flag count |
| 29 | `TCP_window_size` | Unscaled TCP window field | Mean unscaled TCP window field |
| 30 | `tls_record_versions_0x0300` | Indicator for TLS record version SSL 3.0 | Count for TLS record version SSL 3.0 |
| 31 | `tls_record_versions_0x0301` | Indicator for TLS record version 1.0 | Count for TLS record version 1.0 |
| 32 | `tls_record_versions_0x0302` | Indicator for TLS record version 1.1 | Count for TLS record version 1.1 |
| 33 | `tls_record_versions_0x0303` | Indicator for TLS record version 1.2 | Count for TLS record version 1.2 |
| 34 | `tls_record_versions_0x0304` | Indicator for TLS record version 1.3 | Count for TLS record version 1.3 |
| 35 | `tls_handshake_extensions_supported_version_0x0300` | Indicator for Supported version ext: SSL 3.0 | Count for Supported version ext: SSL 3.0 |
| 36 | `tls_handshake_extensions_supported_version_0x0301` | Indicator for Supported version ext: TLS 1.0 | Count for Supported version ext: TLS 1.0 |
| 37 | `tls_handshake_extensions_supported_version_0x0302` | Indicator for Supported version ext: TLS 1.1 | Count for Supported version ext: TLS 1.1 |
| 38 | `tls_handshake_extensions_supported_version_0x0303` | Indicator for Supported version ext: TLS 1.2 | Count for Supported version ext: TLS 1.2 |
| 39 | `tls_handshake_extensions_supported_version_0x0304` | Indicator for Supported version ext: TLS 1.3 | Count for Supported version ext: TLS 1.3 |
| 40 | `tls_handshake_types_0` | Indicator for legacy TLS HelloRequest | Count for legacy TLS HelloRequest |
| 41 | `tls_handshake_types_1` | Indicator for TLS ClientHello | Count for TLS ClientHello |
| 42 | `tls_handshake_types_2` | Indicator for TLS ServerHello | Count for TLS ServerHello |
| 43 | `tls_handshake_types_11` | Indicator for TLS Certificate | Count for TLS Certificate |
| 44 | `tls_handshake_types_12` | Indicator for TLS ServerKeyExchange | Count for TLS ServerKeyExchange |
| 45 | `tls_handshake_types_13` | Indicator for TLS CertificateRequest | Count for TLS CertificateRequest |
| 46 | `tls_handshake_types_14` | Indicator for TLS ServerHelloDone | Count for TLS ServerHelloDone |
| 47 | `tls_handshake_types_15` | Indicator for TLS CertificateVerify | Count for TLS CertificateVerify |
| 48 | `tls_handshake_types_16` | Indicator for TLS ClientKeyExchange | Count for TLS ClientKeyExchange |
| 49 | `tls_handshake_types_20` | Indicator for TLS Finished | Count for TLS Finished |
| 50 | `tls_handshake_types_21` | Indicator for TLS CertificateUrl | Count for TLS CertificateUrl |
| 51 | `tls_handshake_types_22` | Indicator for TLS CertificateStatus | Count for TLS CertificateStatus |
| 52 | `tls_handshake_types_23` | Indicator for TLS SupplementalData | Count for TLS SupplementalData |
| 53 | `tls_handshake_types_24` | Indicator for TLS KeyUpdate (1.3) | Count for TLS KeyUpdate (1.3) |
| 54 | `tls_handshake_types_25` | Indicator for TLS CompressedCertificate | Count for TLS CompressedCertificate |
| 55 | `tls_handshake_types_26` | Indicator for TLS EKTKey | Count for TLS EKTKey |
| 56 | `tls_handshake_types_254` | Indicator for TLS MessageHash | Count for TLS MessageHash |
| 57 | `tls_handshake_ciphersuites_0xc02f` | Indicator for TLS_ECDHE_RSA_AES_128_GCM_SHA256 | Count for TLS_ECDHE_RSA_AES_128_GCM_SHA256 |
| 58 | `tls_handshake_ciphersuites_0xc02b` | Indicator for TLS_ECDHE_ECDSA_AES_128_GCM_SHA256 | Count for TLS_ECDHE_ECDSA_AES_128_GCM_SHA256 |
| 59 | `tls_handshake_ciphersuites_0xc030` | Indicator for TLS_ECDHE_RSA_AES_256_GCM_SHA384 | Count for TLS_ECDHE_RSA_AES_256_GCM_SHA384 |
| 60 | `tls_handshake_ciphersuites_0xc02c` | Indicator for TLS_ECDHE_ECDSA_AES_256_GCM_SHA384 | Count for TLS_ECDHE_ECDSA_AES_256_GCM_SHA384 |
| 61 | `tls_handshake_ciphersuites_0x1301` | Indicator for TLS_AES_128_GCM_SHA256 | Count for TLS_AES_128_GCM_SHA256 |
| 62 | `tls_handshake_ciphersuites_0x1302` | Indicator for TLS_AES_256_GCM_SHA384 | Count for TLS_AES_256_GCM_SHA384 |
| 63 | `tls_handshake_ciphersuites_0x1303` | Indicator for TLS_CHACHA20_POLY1305_SHA256 | Count for TLS_CHACHA20_POLY1305_SHA256 |
| 64 | `tls_handshake_ciphersuites_0x1304` | Indicator for TLS_AES_128_CCM_SHA256 | Count for TLS_AES_128_CCM_SHA256 |
| 65 | `tls_handshake_ciphersuites_0x1305` | Indicator for TLS_AES_128_CCM_8_SHA256 | Count for TLS_AES_128_CCM_8_SHA256 |
| 66 | `tls_handshake_ciphersuites_0x002f` | Indicator for TLS_RSA_AES_128_CBC_SHA | Count for TLS_RSA_AES_128_CBC_SHA |
| 67 | `tls_handshake_ciphersuites_0x0035` | Indicator for TLS_RSA_AES_256_CBC_SHA | Count for TLS_RSA_AES_256_CBC_SHA |
| 68 | `tls_handshake_ciphersuites_0x009c` | Indicator for TLS_RSA_AES_128_GCM_SHA256 | Count for TLS_RSA_AES_128_GCM_SHA256 |
| 69 | `tls_handshake_ciphersuites_0x0000` | Indicator for TLS_NULL_WITH_NULL_NULL | Count for TLS_NULL_WITH_NULL_NULL |
| 70 | `tls_record_content_type_20` | Indicator for ChangeCipherSpec record | Count for ChangeCipherSpec record |
| 71 | `tls_record_content_type_21` | Indicator for Alert record | Count for Alert record |
| 72 | `tls_record_content_type_22` | Indicator for Handshake record | Count for Handshake record |
| 73 | `tls_record_content_type_23` | Indicator for Application Data record | Count for Application Data record |
| 74 | `tls_record_content_type_24` | Indicator for Heartbeat record | Count for Heartbeat record |
| 75 | `TLS_record_length` | First TLS record payload length in bytes | Mean first TLS record payload length per packet |
| 76 | `UDP_length` | UDP datagram length | Average UDP datagram length |
| 77 | `ICMP_type` | ICMP message type | Average ICMP message type |
| 78 | `ICMP_code` | ICMP subtype/code | Average ICMP subtype/code |
| 79 | `Packets` | N/A | Number of packets in the sub-flow |
