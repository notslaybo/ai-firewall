import csv
import io
import ipaddress
import struct
import tempfile
import unittest
from pathlib import Path
from ai_firewall_collector.pcap import packets,transport
from ai_firewall_collector.flows import FlowWriter
from ai_firewall_collector.cli import main


def ip4(sport=40000,dport=443,protocol=6,fragment=0):
    payload=struct.pack('!HH',sport,dport)+(b'\x00'*8+b'\x50\x00'+b'\x00'*6 if protocol==6 else b'\x00\x08\x00\x00')
    header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),0,fragment,64,protocol,0,ipaddress.ip_address('192.0.2.10').packed,ipaddress.ip_address('198.51.100.1').packed)
    return header+payload


def ethernet(payload,kind=0x800): return b'\x00'*12+struct.pack('!H',kind)+payload


def pcap(records,endian='<',nano=False,linktype=1):
    magic=(b'\x4d\x3c\xb2\xa1' if nano else b'\xd4\xc3\xb2\xa1') if endian=='<' else (b'\xa1\xb2\x3c\x4d' if nano else b'\xa1\xb2\xc3\xd4')
    out=magic+struct.pack(endian+'HHIIII',2,4,0,0,128,linktype)
    for stamp,payload in records:
        seconds=int(stamp); fraction=round((stamp-seconds)*(10**9 if nano else 10**6))
        out+=struct.pack(endian+'IIII',seconds,fraction,len(payload),len(payload))+payload
    return out


class CollectorTests(unittest.TestCase):
    def test_endian_and_timestamp_resolutions(self):
        for endian in ('<','>'):
            for nano in (False,True):
                values=list(packets(io.BytesIO(pcap([(300.125,ethernet(ip4()))],endian,nano))))
                self.assertAlmostEqual(values[0][0],300.125)
                self.assertEqual(transport(values[0][2],values[0][3]),('192.0.2.10','198.51.100.1',40000,443,'TCP'))

    def test_ipv6_vlan_loopback_and_linux_links(self):
        udp=struct.pack('!HHHH',40000,53,8,0)
        ip6=struct.pack('!IHBB16s16s',6<<28,8,17,64,ipaddress.ip_address('2001:db8::1').packed,ipaddress.ip_address('2001:db8::2').packed)+udp
        self.assertEqual(transport(ethernet(ip6,0x86dd),1)[-1],'UDP')
        vlan=b'\x00'*12+struct.pack('!HHH',0x8100,1,0x800)+ip4()
        self.assertEqual(transport(vlan,1)[3],443)
        for linktype,payload in [(0,b'\x02\0\0\0'+ip4()),(108,b'\0\0\0\x02'+ip4()),(101,ip4()),(113,b'\0'*14+b'\x08\x00'+ip4()),(276,b'\x08\x00'+b'\0'*18+ip4())]:
            self.assertEqual(transport(payload,linktype)[3],443)

    def test_unsupported_headers_and_fragments_are_not_invented(self):
        self.assertIsNone(transport(ethernet(b'\0'*30,0x806),1))
        self.assertIsNone(transport(ethernet(ip4(fragment=0x2000)),1))
        self.assertIsNone(transport(ethernet(ip4()[:24]),1))
        self.assertIsNone(transport(b'',1))

    def test_bad_pcap_and_truncation_fail(self):
        for data in (b'bad', b'\x0a\x0d\x0d\x0a'+b'\0'*20,pcap([(300,ethernet(ip4()))])[:-1]):
            with self.assertRaises(ValueError):list(packets(io.BytesIO(data)))
        with self.assertRaisesRegex(ValueError,'link type'):
            list(packets(io.BytesIO(pcap([],linktype=258))))
        data=pcap([])+struct.pack('<IIII',0,0,129,129)
        with self.assertRaisesRegex(ValueError,'length'):list(packets(io.BytesIO(data)))

    def test_five_tuple_counts_duration_and_partial_windows(self):
        out=io.StringIO();writer=FlowWriter(out)
        connection=transport(ethernet(ip4()),1)
        writer.add(301,54,connection);writer.add(303,54,connection)
        writer.add(601,54,connection);writer.add(901,54,connection)
        writer.flush()
        rows=list(csv.DictReader(io.StringIO(out.getvalue())))
        self.assertEqual([r['window_complete'] for r in rows],['false','true','false'])
        self.assertEqual(rows[0]['packets'],'2');self.assertEqual(rows[0]['bytes'],'108')
        self.assertEqual(rows[0]['duration_ms'],'2000')
        self.assertEqual(len({r['flow_id'] for r in rows}),3)

    def test_limits_and_cross_window_reordering_fail(self):
        writer=FlowWriter(io.StringIO(),max_flows=1)
        connection=transport(ethernet(ip4()),1);writer.add(301,54,connection)
        with self.assertRaisesRegex(ValueError,'limit'):writer.add(302,54,transport(ethernet(ip4(dport=22)),1))
        with self.assertRaisesRegex(ValueError,'Out-of-order'):writer.add(299,54,connection)

    def test_installed_cli_conversion_and_project_compatibility(self):
        import sys
        sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'AiDemo'))
        from firewall import windows
        with tempfile.TemporaryDirectory() as temp:
            source=Path(temp)/'input.pcap';output=Path(temp)/'flows.csv'
            source.write_bytes(pcap([(301,ethernet(ip4())),(303,ethernet(ip4())),(304,ethernet(ip4(dport=22)))]))
            self.assertEqual(main(['ingest-pcap','--input',str(source),'--output',str(output)]),0)
            features=windows(output)
            self.assertEqual(features[0]['flows'],2)
            self.assertEqual(features[0]['packets'],3)
            self.assertEqual(features[0]['unique_destination_ports'],2)
            before=output.read_bytes()
            self.assertEqual(main(['ingest-pcap','--input',str(source),'--output',str(output)]),1)
            self.assertEqual(output.read_bytes(),before)


if __name__=='__main__':unittest.main()
