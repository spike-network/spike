package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

const (
	clientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	frameData     = 0
	frameHeaders  = 1
	frameSettings = 4
	frameGoAway   = 7
	frameWindow   = 8

	flagAck        = 0x1
	flagEndStream  = 0x1
	flagEndHeaders = 0x4

	settingEnableConnectProto  = 8
	connectionWindowIncrement  = 1 << 24
	maximumAcceptedFrameLength = 1 << 20
)

type frame struct {
	typeID   byte
	flags    byte
	streamID uint32
	payload  []byte
}

type server struct {
	listener       net.Listener
	authorization  string
	advertise      bool
	fragmentOutput bool
	connections    int
	streams        int
}

func main() {
	if len(os.Args) < 4 {
		log.Fatal("usage: h2-connect-udp-reference <listen-address> <certificate> <private-key>")
	}
	certificate, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	listener, err := tls.Listen("tcp", os.Args[1], &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		log.Fatal(err)
	}
	authorization := "Basic " + base64.StdEncoding.EncodeToString([]byte("mock-user:mock-pass"))
	s := &server{
		listener:       listener,
		authorization:  authorization,
		advertise:      os.Getenv("SPIKE_H2_CONNECT_UDP_NO_EXTENDED_CONNECT") != "1",
		fragmentOutput: os.Getenv("SPIKE_H2_CONNECT_UDP_FRAGMENT_OUTPUT") == "1",
	}
	log.Printf("reference h2 CONNECT-UDP server listening on %s", listener.Addr())
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		s.connections++
		connectionID := s.connections
		log.Printf("connection=%d accepted", connectionID)
		go func() {
			if err := s.serveConnection(conn, connectionID); err != nil && !errors.Is(err, io.EOF) {
				log.Printf("connection=%d error=%q", connectionID, err)
			}
		}()
	}
}

func (s *server) serveConnection(conn net.Conn, connectionID int) error {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	preface := make([]byte, len(clientPreface))
	if _, err := io.ReadFull(reader, preface); err != nil {
		return err
	}
	if string(preface) != clientPreface {
		return errors.New("invalid HTTP/2 client preface")
	}
	settings := []byte{}
	if s.advertise {
		settings = appendSetting(settings, settingEnableConnectProto, 1)
	}
	if err := writeFrame(conn, frameSettings, 0, 0, settings); err != nil {
		return err
	}
	if err := writeFrame(conn, frameWindow, 0, 0, uint32Bytes(connectionWindowIncrement)); err != nil {
		return err
	}
	streams := map[uint32]*udpStream{}
	headerDecoder := hpack.NewDecoder(4096, nil)
	for {
		incoming, err := readFrame(reader)
		if err != nil {
			return err
		}
		switch incoming.typeID {
		case frameSettings:
			if incoming.flags&flagAck == 0 {
				if err := writeFrame(conn, frameSettings, flagAck, 0, nil); err != nil {
					return err
				}
			}
		case frameHeaders:
			if !s.advertise {
				return errors.New("received request while extended CONNECT was disabled")
			}
			headers, err := decodeHeaders(headerDecoder, incoming.payload)
			if err != nil {
				return err
			}
			status := "200"
			if headers[":method"] != "CONNECT" || headers[":protocol"] != "connect-udp" {
				status = "400"
			} else if headers["proxy-authorization"] != s.authorization {
				status = "407"
			}
			host, port, err := parseConnectUDPPath(headers[":path"])
			if err != nil {
				status = "400"
			}
			response := append(indexedHeader(8), literalHeader("capsule-protocol", "?1")...)
			if status != "200" {
				response = append(statusHeader(status), literalHeader("capsule-protocol", "?1")...)
			}
			if err := writeFrame(conn, frameHeaders, flagEndHeaders, incoming.streamID, response); err != nil {
				return err
			}
			if status == "200" {
				udp, err := net.Dial("udp", net.JoinHostPort(host, strconv.Itoa(port)))
				if err != nil {
					return err
				}
				stream := &udpStream{conn: udp, decoder: capsuleDecoder{}}
				streams[incoming.streamID] = stream
				s.streams++
				log.Printf("connection=%d stream=%d target=%s:%d", connectionID, s.streams, host, port)
			}
		case frameData:
			stream := streams[incoming.streamID]
			if stream == nil {
				continue
			}
			if len(incoming.payload) > 0 {
				if err := writeFrame(conn, frameWindow, 0, incoming.streamID, uint32Bytes(uint32(len(incoming.payload)))); err != nil {
					return err
				}
				if err := writeFrame(conn, frameWindow, 0, 0, uint32Bytes(uint32(len(incoming.payload)))); err != nil {
					return err
				}
			}
			stream.decoder.push(incoming.payload)
			for {
				payload, ok, err := stream.decoder.next()
				if err != nil {
					return err
				}
				if !ok {
					break
				}
				if _, err := stream.conn.Write(payload); err != nil {
					return err
				}
				buffer := make([]byte, 65_535)
				length, err := stream.conn.Read(buffer)
				if err != nil {
					return err
				}
				capsule := encodeCapsule(buffer[:length])
				if s.fragmentOutput && len(capsule) > 2 {
					if err := writeFrame(conn, frameData, 0, incoming.streamID, capsule[:1]); err != nil {
						return err
					}
					capsule = capsule[1:]
				}
				if err := writeFrame(conn, frameData, 0, incoming.streamID, capsule); err != nil {
					return err
				}
			}
			if incoming.flags&flagEndStream != 0 {
				stream.conn.Close()
				delete(streams, incoming.streamID)
			}
		case frameGoAway:
			return nil
		}
	}
}

type udpStream struct {
	conn    net.Conn
	decoder capsuleDecoder
}

type capsuleDecoder struct {
	buffer []byte
}

func (d *capsuleDecoder) push(data []byte) {
	d.buffer = append(d.buffer, data...)
}

func (d *capsuleDecoder) next() ([]byte, bool, error) {
	typeID, typeLength, ok := decodeVarint(d.buffer)
	if !ok {
		return nil, false, nil
	}
	length, lengthLength, ok := decodeVarint(d.buffer[typeLength:])
	if !ok {
		return nil, false, nil
	}
	headerLength := typeLength + lengthLength
	if length > 65_543 {
		return nil, false, errors.New("capsule too large")
	}
	if uint64(len(d.buffer)-headerLength) < length {
		return nil, false, nil
	}
	value := d.buffer[headerLength : headerLength+int(length)]
	d.buffer = d.buffer[headerLength+int(length):]
	if typeID != 0 {
		return d.next()
	}
	contextID, contextLength, ok := decodeVarint(value)
	if !ok || contextID != 0 {
		return nil, false, errors.New("unsupported CONNECT-UDP context")
	}
	return append([]byte(nil), value[contextLength:]...), true, nil
}

func readFrame(reader io.Reader) (frame, error) {
	header := make([]byte, 9)
	if _, err := io.ReadFull(reader, header); err != nil {
		return frame{}, err
	}
	length := int(header[0])<<16 | int(header[1])<<8 | int(header[2])
	if length > maximumAcceptedFrameLength {
		return frame{}, errors.New("HTTP/2 frame too large")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return frame{}, err
	}
	return frame{
		typeID:   header[3],
		flags:    header[4],
		streamID: binary.BigEndian.Uint32(header[5:9]) & 0x7fff_ffff,
		payload:  payload,
	}, nil
}

func writeFrame(writer io.Writer, typeID, flags byte, streamID uint32, payload []byte) error {
	if len(payload) > 0xff_ffff {
		return errors.New("HTTP/2 frame exceeds 24-bit length")
	}
	header := []byte{
		byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)),
		typeID, flags, 0, 0, 0, 0,
	}
	binary.BigEndian.PutUint32(header[5:], streamID&0x7fff_ffff)
	if _, err := writer.Write(header); err != nil {
		return err
	}
	_, err := writer.Write(payload)
	return err
}

func appendSetting(buffer []byte, id uint16, value uint32) []byte {
	entry := make([]byte, 6)
	binary.BigEndian.PutUint16(entry, id)
	binary.BigEndian.PutUint32(entry[2:], value)
	return append(buffer, entry...)
}

func uint32Bytes(value uint32) []byte {
	buffer := make([]byte, 4)
	binary.BigEndian.PutUint32(buffer, value)
	return buffer
}

func decodeHeaders(decoder *hpack.Decoder, block []byte) (map[string]string, error) {
	fields, err := decoder.DecodeFull(block)
	if err != nil {
		return nil, err
	}
	headers := map[string]string{}
	for _, field := range fields {
		headers[strings.ToLower(field.Name)] = field.Value
	}
	return headers, nil
}

func indexedHeader(index byte) []byte {
	return []byte{0x80 | index}
}

func statusHeader(status string) []byte {
	return literalHeader(":status", status)
}

func literalHeader(name, value string) []byte {
	buffer := []byte{0}
	buffer = appendHPACKString(buffer, name)
	buffer = appendHPACKString(buffer, value)
	return buffer
}

func appendHPACKString(buffer []byte, value string) []byte {
	buffer = appendHPACKInt(buffer, uint64(len(value)), 7, 0)
	return append(buffer, value...)
}

func appendHPACKInt(buffer []byte, value uint64, prefix byte, highBits byte) []byte {
	mask := uint64((1 << prefix) - 1)
	if value < mask {
		return append(buffer, highBits|byte(value))
	}
	buffer = append(buffer, highBits|byte(mask))
	value -= mask
	for value >= 128 {
		buffer = append(buffer, byte(value&0x7f)|0x80)
		value >>= 7
	}
	return append(buffer, byte(value))
}

func parseConnectUDPPath(path string) (string, int, error) {
	const prefix = "/.well-known/masque/udp/"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, "/") {
		return "", 0, errors.New("invalid CONNECT-UDP path")
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/"), "/")
	if len(parts) != 2 {
		return "", 0, errors.New("invalid CONNECT-UDP target")
	}
	port, err := strconv.Atoi(parts[1])
	if err != nil || port <= 0 || port > 65_535 {
		return "", 0, errors.New("invalid CONNECT-UDP port")
	}
	return parts[0], port, nil
}

func encodeCapsule(payload []byte) []byte {
	value := append([]byte{0}, payload...)
	buffer := appendVarint(nil, 0)
	buffer = appendVarint(buffer, uint64(len(value)))
	return append(buffer, value...)
}

func appendVarint(buffer []byte, value uint64) []byte {
	switch {
	case value <= 63:
		return append(buffer, byte(value))
	case value <= 16_383:
		encoded := uint16(value) | 0x4000
		return binary.BigEndian.AppendUint16(buffer, encoded)
	case value <= 1_073_741_823:
		encoded := uint32(value) | 0x8000_0000
		return binary.BigEndian.AppendUint32(buffer, encoded)
	default:
		return binary.BigEndian.AppendUint64(buffer, value|0xc000_0000_0000_0000)
	}
}

func decodeVarint(buffer []byte) (uint64, int, bool) {
	if len(buffer) == 0 {
		return 0, 0, false
	}
	length := 1 << (buffer[0] >> 6)
	if len(buffer) < int(length) {
		return 0, 0, false
	}
	value := uint64(buffer[0] & 0x3f)
	for _, next := range buffer[1:length] {
		value = value<<8 | uint64(next)
	}
	return value, int(length), true
}
