# PyNet

A TShark-like network packet analyzer built in pure Python.

## Description

PyNet is a command-line tool for capturing and analyzing network packets in real-time. It provides features similar to Wireshark's `tshark`, allowing you to inspect network traffic, filter packets, and view detailed information about different protocols.

## Features

-   **Packet Capturing:** Capture live traffic from a specified network interface.
-   **Protocol Parsing:** Parses Ethernet, IP, TCP, UDP, and ICMP headers.
-   **Application Protocol Identification:** Identifies common application protocols (HTTP, DNS, etc.).
-   **Display Filtering:** Filter displayed packets based on their properties.
-   **Multiple Output Formats:** Save captured packets to `.txt`, `.json`, or `.csv` files.
-   **Statistics Engine:** Provides summary statistics about the captured traffic.

## Usage

```bash
sudo python3 pynet.py [options]
```

### Options

-   `-i, --interface`: Network interface to capture from (e.g., `eth0`, `wlan0`).
-   `-c, --count`: Number of packets to capture.
-   `-t, --timeout`: Capture duration in seconds.
-   `-d, --display-filter`: Filter for displaying packets (e.g., `"tcp.port == 80"`).
-   `-o, --output`: Save captured packets to a file.
-   `--stats`: Export capture statistics to a JSON file.
-   `-m, --mode`: Display mode (`summary`, `detailed`, `verbose`).
-   `-v, --verbose`: Enable verbose output.

### Examples

-   Capture 100 packets from `eth0`:
    ```bash
    sudo python3 pynet.py -i eth0 -c 100
    ```
-   Capture traffic on port 80 and save to a JSON file:
    ```bash
    sudo python3 pynet.py -i eth0 -d "tcp.port == 80" -o capture.json
    ```
-   Capture for 60 seconds and generate statistics:
    ```bash
    sudo python3 pynet.py -i eth0 -t 60 --stats stats.json
    ```
