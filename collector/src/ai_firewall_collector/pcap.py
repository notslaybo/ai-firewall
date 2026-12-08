"""Bounded streaming classic-PCAP reader and TCP/UDP header extraction."""
import ipaddress
import struct

MAGIC = {b'\xd4\xc3\xb2\xa1':('<',10**6), b'\xa1\xb2\xc3\xd4':('>',10**6),
         b'\x4d\x3c\xb2\xa1':('<',10**9), b'\xa1\xb2\x3c\x4d':('>',10**9)}
LINK_TYPES = {0,1,12,101,108,113,276}


def read_exact(stream, size, eof=False):
    result = bytearray()
    while len(result) < size:
        chunk = stream.read(size-len(result))
        if not chunk:
            if eof and not result: return None
            raise ValueError('Truncated PCAP stream')
        result.extend(chunk)
    return bytes(result)


def packets(stream):
    header = read_exact(stream,24)
    if header[:4] not in MAGIC:
        raise ValueError('Expected classic PCAP, not pcapng. Use tcpdump -w -.')
    endian, resolution = MAGIC[header[:4]]
    major,minor,_,_,snaplen,network = struct.unpack(endian+'HHIIII',header[4:])
    linktype = network & 0xffff
    if (major,minor) != (2,4) or not 0 < snaplen <= 1048576:
        raise ValueError('Unsupported PCAP version or capture size')
    if linktype not in LINK_TYPES:
        raise ValueError(f'Unsupported link type {linktype}; use Ethernet, raw IP, loopback, or Linux cooked capture.')
    while True:
        header = read_exact(stream,16,eof=True)
        if header is None: return
        seconds,fraction,size,original = struct.unpack(endian+'IIII',header)
        if size > snaplen or size > original or fraction >= resolution:
            raise ValueError('Invalid PCAP record length or timestamp')
        yield seconds+fraction/resolution, original, read_exact(stream,size), linktype


def transport(packet, linktype):
    """Return source, destination, source port, destination port, protocol or None.

    Fragments and unsupported/truncated headers are skipped rather than guessed.
    Only IPv4 and IPv6 TCP/UDP are accepted; never retain application payloads.
    """
    if linktype == 1:
        if len(packet)<14: return None
        kind = int.from_bytes(packet[12:14],'big'); offset=14
        for _ in range(2):
            if kind not in (0x8100,0x88a8): break
            if len(packet)<offset+4: return None
            kind=int.from_bytes(packet[offset+2:offset+4],'big');offset+=4
        if kind not in (0x800,0x86dd): return None
    elif linktype in (0,108): offset=4
    elif linktype == 113:
        if len(packet)<16 or int.from_bytes(packet[14:16],'big') not in (0x800,0x86dd): return None
        offset=16
    elif linktype == 276:
        if len(packet)<20 or int.from_bytes(packet[:2],'big') not in (0x800,0x86dd): return None
        offset=20
    else: offset=0
    ip=packet[offset:]
    if not ip: return None
    version=ip[0]>>4
    if version==4:
        if len(ip)<20: return None
        length=(ip[0]&15)*4
        if length<20 or len(ip)<length+4 or int.from_bytes(ip[2:4],'big')<length+4: return None
        if int.from_bytes(ip[6:8],'big') & 0x3fff: return None
        packet_end=int.from_bytes(ip[2:4],'big')
        protocol=ip[9];src=str(ipaddress.ip_address(ip[12:16]));dst=str(ipaddress.ip_address(ip[16:20]))
    elif version==6:
        if len(ip)<44 or int.from_bytes(ip[4:6],'big')<4: return None
        protocol=ip[6];length=40;packet_end=40+int.from_bytes(ip[4:6],'big')
        src=str(ipaddress.ip_address(ip[8:24]));dst=str(ipaddress.ip_address(ip[24:40]))
        # Bounded traversal of common IPv6 extension headers. Fragment/AH/ESP skipped.
        for _ in range(8):
            if protocol not in (0,43,60): break
            if len(ip)<length+2: return None
            next_header=ip[length]; extension=(ip[length+1]+1)*8
            length+=extension;protocol=next_header
        if len(ip)<length+4: return None
    else: return None
    if protocol not in (6,17): return None
    required=20 if protocol==6 else 8
    if len(ip)<length+required or packet_end<length+required: return None
    if protocol==6 and ((ip[length+12]>>4)*4<20 or packet_end<length+(ip[length+12]>>4)*4): return None
    source_port,destination_port=struct.unpack('!HH',ip[length:length+4])
    return src,dst,source_port,destination_port, 'TCP' if protocol==6 else 'UDP'
