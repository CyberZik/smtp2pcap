from __future__ import annotations
import mimetypes
import tempfile
from pathlib import Path
import streamlit as st
from smtp2pcap.config import NetworkConfig
from smtp2pcap.engine import generate_pcap
from smtp2pcap.mime_builder import add_attachments_to_smtp_script
from smtp2pcap.parser import parse_smtp_input

st.set_page_config(page_title="smtp2pcap", page_icon="✉️", layout="wide")
st.markdown("""
<style>
.block-container{max-width:1440px;padding-top:2rem;padding-bottom:3rem}
.hero{padding:1.4rem 1.6rem;border:1px solid rgba(128,128,128,.25);border-radius:16px;margin-bottom:1rem}
.hero h1{margin:0 0 .35rem 0;letter-spacing:-.04em}
.muted{opacity:.72}
div[data-testid="stMetric"]{border:1px solid rgba(128,128,128,.22);padding:12px;border-radius:12px}
</style>
<div class="hero"><h1>✉️ smtp2pcap</h1><div class="muted">Build SMTP conversations and generate packet-level PCAP files. Offline by design.</div></div>
""", unsafe_allow_html=True)

for key, default in (("last_pcap",None),("last_name","smtp2pcap_capture.pcap"),("last_stats",None)):
    if key not in st.session_state: st.session_state[key]=default

with st.sidebar:
    st.header("Network configuration")
    st.caption("Synthetic documentation addresses are used by default.")
    src_ip=st.text_input("Source IPv4","192.0.2.10")
    dst_ip=st.text_input("Destination IPv4","192.0.2.25")
    src_mac=st.text_input("Source MAC","02:00:00:00:00:10")
    dst_mac=st.text_input("Destination MAC","02:00:00:00:00:25")
    c1,c2=st.columns(2)
    with c1:
        src_port=st.number_input("Source port",1,65535,49152)
        ttl=st.number_input("TTL",1,255,64)
    with c2:
        dst_port=st.number_input("Destination port",1,65535,25)
        segment_size=st.number_input("TCP payload size",1,65535,1460)
    window=st.number_input("TCP window",1,65535,64240)
    start_time=st.number_input("PCAP start timestamp",value=1700000000.0,step=1.0,format="%.3f")
    delay=st.number_input("Inter-packet delay (seconds)",min_value=0.0,value=0.001,step=0.001,format="%.3f")

left,right=st.columns([1.65,1],gap="large")
with left:
    st.subheader("SMTP conversation")
    st.caption("Paste a client-side SMTP script. Server replies are synthesized.")
    default_script="""MAIL FROM:<sender@example.test>
RCPT TO:<support@example.test>
DATA
From: External Sender <sender@example.test>
To: Support <support@example.test>
Cc: "Jane Example" <jane@example.test>
Subject: Support request
Content-Type: text/plain; charset=UTF-8

Please help with this issue.
"""
    smtp_script=st.text_area("SMTP input",value=default_script,height=390,label_visibility="collapsed")
    st.caption("EHLO is inserted automatically if missing. A single-dot line can terminate the message.")
with right:
    st.subheader("Email attachments")
    st.caption("Attach files to be encoded into MIME parts inside SMTP DATA.")
    uploads=st.file_uploader("Choose files",accept_multiple_files=True,label_visibility="collapsed")
    if uploads:
        total=sum(len(item.getvalue()) for item in uploads)
        st.write(f"**{len(uploads)} file(s)** · {total:,} bytes")
        for item in uploads:
            mime,_=mimetypes.guess_type(item.name)
            st.write(f"📎 `{item.name}` · {mime or 'application/octet-stream'} · {len(item.getvalue()):,} bytes")
    else:
        st.info("No attachments selected. Plain-text or HTML email generation is supported.")
    output_name=st.text_input("Output filename","smtp2pcap_capture.pcap")
    st.markdown("---")
    st.markdown("**Generation mode**")
    st.success("Offline packet construction",icon="🧩")
    st.caption("No packets are transmitted. Ethernet, IPv4 and TCP frames are constructed and saved to PCAP.")

st.markdown("---")
run_col,note_col=st.columns([1,2])
with run_col:
    generate=st.button("⚡ Generate PCAP",type="primary",use_container_width=True)
with note_col:
    st.caption("Use only in authorized security testing. Captures are synthetic, not a live SMTP connection.")

if generate:
    try:
        if not smtp_script.strip(): raise ValueError("Paste an SMTP conversation before generating a capture.")
        attachments=[]
        for item in uploads or []:
            mime,_=mimetypes.guess_type(item.name)
            attachments.append((item.name,item.getvalue(),mime or "application/octet-stream"))
        final_script=add_attachments_to_smtp_script(smtp_script,attachments) if attachments else smtp_script
        actions=parse_smtp_input(final_script)
        cfg=NetworkConfig(src_ip=src_ip,dst_ip=dst_ip,src_mac=src_mac,dst_mac=dst_mac,
            src_port=int(src_port),dst_port=int(dst_port),ttl=int(ttl),window=int(window),
            segment_size=int(segment_size),start_time=float(start_time),inter_packet_delay=float(delay))
        with tempfile.NamedTemporaryFile(suffix=".pcap",delete=False) as tmp: temp_path=Path(tmp.name)
        try:
            packets=generate_pcap(actions,str(temp_path),cfg)
            pcap_bytes=temp_path.read_bytes()
        finally: temp_path.unlink(missing_ok=True)
        st.session_state.last_pcap=pcap_bytes
        st.session_state.last_name=Path(output_name).name if output_name.strip() else "smtp2pcap_capture.pcap"
        st.session_state.last_stats={"packets":len(packets),"bytes":len(pcap_bytes),"smtp_actions":len(actions),"attachments":len(attachments)}
        st.success("PCAP generated successfully.")
    except Exception as exc:
        st.error(f"Generation failed: {exc}")

if st.session_state.last_pcap:
    st.markdown("---")
    st.subheader("Generated capture")
    stats=st.session_state.last_stats or {}
    c1,c2,c3,c4=st.columns(4)
    c1.metric("Packets",f"{stats.get('packets',0):,}")
    c2.metric("PCAP size",f"{stats.get('bytes',0):,} B")
    c3.metric("SMTP actions",stats.get("smtp_actions",0))
    c4.metric("Attachments",stats.get("attachments",0))
    st.download_button("⬇️ Download PCAP",data=st.session_state.last_pcap,file_name=st.session_state.last_name,
        mime="application/vnd.tcpdump.pcap",type="primary")
    with st.expander("Capture details"): st.json(stats)
