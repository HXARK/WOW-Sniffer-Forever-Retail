"""Decode a selected TCP connection from PCAP to PKT.

Requires SYN/FIN, encryption boundaries and local keys. Missing data aborts
decoding and leaves the output unfinalized.
"""
from .limits import MAX_BYTES, MAX_PACKETS, MAX_PKT_BYTES
from .pcap import iter_tcp
from .tcp import TCPStream
from .decoder import DirectionDecoder
from .pkt_writer import PKTWriter
import ipaddress


def _endpoint(value):
    if type(value) not in (tuple,list) or len(value)!=2:
        raise ValueError('invalid_endpoint')
    address,port=value
    if type(address) is not str or type(port) is not int or not 1<=port<=65535:
        raise ValueError('invalid_endpoint')
    return str(ipaddress.IPv4Address(address)),port


def replay(source, destination, *, profile, client, server, keys, encrypted_from,
           max_packets=MAX_PACKETS, max_bytes=MAX_BYTES, validate_output=None, process_exited=False,
           metadata=None, connection_index=0, interrupted=False,
           progress=None):
    """Export authenticated messages from one captured connection.

    interrupted accepts a capture that was cut off or has a gap: each direction
    keeps the authenticated messages before that point and the receipt never
    claims complete transport. progress receives the number of capture bytes read.
    """
    from .capture_metadata import validate_metadata
    metadata = validate_metadata(metadata) if metadata is not None else None
    if type(connection_index) is not int or not 0 <= connection_index < 2**31:
        raise ValueError('invalid_connection')
    client=_endpoint(client);server=_endpoint(server)
    if client==server:raise ValueError('invalid_endpoints')
    codecs={d:DirectionDecoder(profile,d,encrypted_from=encrypted_from[d],key=keys[d])
            for d in ('client','server')}
    streams={};starts={};ends={};broken=set();undecoded=0;writer=None;started=None;selected=0;reset_seen=False
    ordered=continued=0
    def packets():
        try:yield from iter_tcp(source,max_packets=max_packets,max_bytes=max_bytes)
        except ValueError as exc:
            # A sniffer that was closed abruptly leaves an unfinished last record.
            if not interrupted or str(exc) not in ('truncated_pcap','truncated_or_invalid_record'):raise
    try:
        for count,packet in enumerate(packets(),1):
            if progress is not None and not count%2048:progress(source.tell())
            pair=((packet.source,packet.source_port),(packet.destination,packet.destination_port))
            if pair==(client,server):direction='client'
            elif pair==(server,client):direction='server'
            else:continue
            selected+=1
            if started is None:
                started=packet.timestamp_ns
                options = {'locale': metadata['locale'], 'utc_offset_seconds': metadata['utc_offset_seconds']} if metadata else {}
                writer=PKTWriter(destination,build=profile.build,start_unix=started//10**9,start_ticks=0,max_bytes=MAX_PKT_BYTES,**options)
            # PKT start_unix is whole seconds. Preserve the fractional second
            # in each record, including when comparing separate connections.
            ticks=packet.timestamp_ns//10**6-(started//10**9)*1000
            if packet.timestamp_ns<started or not 0<=ticks<2**32:
                raise ValueError('timestamp_out_of_range')
            if packet.flags & 4:
                reset_seen=True
                if not process_exited and not interrupted:raise ValueError('connection_reset')
            if packet.flags & 2:
                sequence=(packet.sequence+1)%(2**32)
                if direction in starts:
                    if starts[direction]!=sequence:raise ValueError('connection_reused')
                else:
                    starts[direction]=sequence;streams[direction]=TCPStream(sequence)
            if direction not in streams:raise ValueError('missing_tcp_handshake')
            sequence=(packet.sequence+bool(packet.flags & 2))%(2**32)
            if packet.payload and direction in broken:
                undecoded+=len(packet.payload)
            elif packet.payload:
                try:messages=codecs[direction].feed(streams[direction].feed(sequence,packet.payload))
                except ValueError as exc:
                    # A direction that never authenticated has the wrong key, not a gap.
                    if (not interrupted or str(exc)=='authentication_failed' and
                            codecs[direction].frames<=encrypted_from[direction]):raise
                    broken.add(direction);undecoded+=len(packet.payload);messages=()
                for opcode,payload in messages:
                    options = {'timestamp_ns': packet.timestamp_ns} if metadata else {}
                    writer.append(direction,connection_index,ticks,opcode,payload,**options)
                    ordered+=direction=='server' and opcode==profile.handshake.connect_to
                    continued+=direction=='client' and opcode==profile.handshake.auth_continued
            if packet.flags & 1:
                end=(sequence+len(packet.payload))%(2**32)
                if direction in ends and ends[direction]!=end:raise ValueError('conflicting_fin')
                ends[direction]=end
        if writer is None:raise ValueError('selected_connection_not_found')
        for direction in ('client','server'):
            if direction not in streams:raise ValueError('missing_direction')
            if interrupted and (direction in broken or ends.get(direction)!=streams[direction].next_sequence):
                undecoded+=streams[direction].buffered_bytes+codecs[direction].framer.buffered_bytes
                continue
            streams[direction].finish()
            if ends.get(direction)!=streams[direction].next_sequence and not process_exited:
                raise ValueError('connection_not_fully_captured')
            codecs[direction].finish()
        # Require an authenticated frame; a plaintext handshake cannot validate the key.
        if not any(c.frames > encrypted_from[d] for d,c in codecs.items()):
            raise ValueError('no_authenticated_frames')
        if validate_output is not None:
            writer.stream.flush()
            validate_output(writer.partial, writer.records)
        receipt=writer.commit()
        closed=not broken and all(ends.get(d)==streams[d].next_sequence for d in streams)
        receipt.update({'selected_tcp_packets':selected,'world_frames':sum(c.frames for c in codecs.values()),
                        'transport_complete':not reset_seen and closed,
                        'termination_basis':'process_exit' if process_exited else 'tcp_fin' if closed else 'capture_interrupted',
                        'undecoded_bytes':undecoded,
                        'connections_ordered':ordered,'continued_connection':bool(continued),
                        'frames_by_direction':{d:c.frames for d,c in codecs.items()},
                        'authenticated_frames':sum(max(0,c.frames-encrypted_from[d]) for d,c in codecs.items()),
                        'build':profile.build,'profile_evidence':profile.evidence,
                        'time_basis':'packet_completing_message','source':'local_pcap',
                        'extended_metadata': metadata is not None, 'connection_index': connection_index,
                        'utc_offset_seconds': metadata['utc_offset_seconds'] if metadata else None,
                        'locale': metadata['locale'] if metadata else 'enUS',
                        'build_compatibility_verified':profile.live_verified})
        return receipt
    finally:
        for codec in codecs.values():codec.close()
        if writer is not None:writer.close()
