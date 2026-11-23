import dpkt
with open("data/samples/vnc-sample.pcap", "rb") as f:
    pcap = dpkt.pcap.Reader(f)
    print("dlt =", getattr(pcap, "dlt", "нет атрибута"))
    print("dloff =", getattr(pcap, "dloff", "нет атрибута"))
    for i, (ts, buf) in enumerate(pcap):
        if i >= 5:
            break
        print(f"--- packet {i+1}, first 20 bytes hex ---")
        print(buf[:20].hex())