
import {
  concatUint8Arrays
} from './utils.js';


const TLS_VERSION = {
  TLS1_0: 0x0301,
  TLS1_1: 0x0302,
  TLS1_2: 0x0303,
  TLS1_3: 0x0304
};

const DTLS_VERSION = {
  DTLS1_0: 0xFEFF,
  DTLS1_2: 0xFEFD,
  DTLS1_3: 0xFEFC
};

/**
 * Does `v` denote the TLS 1.3 *message* format?
 *
 * SINGLE SOURCE OF TRUTH for every "is this 1.3?" branch in this file.
 * The reason it has to exist: DTLS 1.3 is TLS 1.3 at the message layer, but
 * its version constant is 0xFEFC, not 0x0304. Every `v === TLS_VERSION.TLS1_3`
 * comparison is therefore silently FALSE for DTLS 1.3, and silently selects
 * the legacy TLS 1.2 encoding of whatever message is being built.
 *
 * That is not hypothetical: build_certificate below did exactly this, so a
 * DTLS 1.3 server emitted a TLS 1.2 Certificate (no certificate_request_context,
 * no per-entry extensions vector). The peer parsed byte 0 as the context length
 * — which happened to be 0x00 and so passed — then read the next three bytes as
 * certificate_list length and got a value far past the end of the message.
 * BoringSSL answers that with decode_error(50).
 *
 * It only ever bit the server role, because the client-side Certificate call
 * sites hardcode TLS_VERSION.TLS1_3 instead of passing the negotiated version.
 * Two copies of this library also agree with each other, because
 * parse_certificate sniffs both encodings — so only a conforming peer objects.
 */
function is_tls13_wire(v) {
  return v === TLS_VERSION.TLS1_3 || v === DTLS_VERSION.DTLS1_3;
}

/** A version's node:tls name ('TLSv1.3', 'DTLSv1.2' …), or null. */
function version_name(v) {
  switch (v) {
    case TLS_VERSION.TLS1_3: return 'TLSv1.3';
    case TLS_VERSION.TLS1_2: return 'TLSv1.2';
    case DTLS_VERSION.DTLS1_3: return 'DTLSv1.3';
    case DTLS_VERSION.DTLS1_2: return 'DTLSv1.2';
  }
  return null;
}

/** Companion to is_tls13_wire for the 1.2 message format. */
function is_tls12_wire(v) {
  return v === TLS_VERSION.TLS1_2 || v === DTLS_VERSION.DTLS1_2;
}

const TLS_CONTENT_TYPE = {
  CHANGE_CIPHER_SPEC: 20,
  ALERT: 21,
  HANDSHAKE: 22,
  APPLICATION_DATA: 23
};

// The largest one handshake message may be, as its header declares it, or a
// CompressedCertificate decompressed to. OpenSSL allows a ClientHello of
// 128 KB and certificate chains up to 100 KB (max_cert_list). The 24-bit
// length would allow 16 MB — memory a
// peer could make us hold, or inflate a few hundred bytes into, before it
// has proven anything. A maxHandshakeSize below it lowers it.
const HANDSHAKE_MESSAGE_MAX = 128 * 1024;

const TLS_ALERT_LEVEL = {
  WARNING: 1,
  FATAL: 2
};

const TLS_ALERT = {
  CLOSE_NOTIFY: 0,
  UNEXPECTED_MESSAGE: 10,
  BAD_RECORD_MAC: 20,
  RECORD_OVERFLOW: 22,
  HANDSHAKE_FAILURE: 40,
  BAD_CERTIFICATE: 42,
  UNSUPPORTED_CERTIFICATE: 43,
  CERTIFICATE_EXPIRED: 45,
  CERTIFICATE_UNKNOWN: 46,
  ILLEGAL_PARAMETER: 47,
  UNKNOWN_CA: 48,
  DECODE_ERROR: 50,
  DECRYPT_ERROR: 51,
  PROTOCOL_VERSION: 70,
  INSUFFICIENT_SECURITY: 71,
  INTERNAL_ERROR: 80,
  INAPPROPRIATE_FALLBACK: 86,   // RFC 7507 (TLS_FALLBACK_SCSV)
  USER_CANCELED: 90,
  MISSING_EXTENSION: 109,
  UNSUPPORTED_EXTENSION: 110,
  NO_RENEGOTIATION: 100,
  UNRECOGNIZED_NAME: 112,
  CERTIFICATE_REQUIRED: 116,
  NO_APPLICATION_PROTOCOL: 120,
  ECH_REQUIRED: 121
};

const TLS_MESSAGE_TYPE = {
  CLIENT_HELLO: 1,
  SERVER_HELLO: 2,
  NEW_SESSION_TICKET: 4,
  END_OF_EARLY_DATA: 5,
  ENCRYPTED_EXTENSIONS: 8,
  REQUEST_CONNECTION_ID: 9,     // DTLS 1.3 (RFC 9147 §5.8.4)
  NEW_CONNECTION_ID: 10,        // DTLS 1.3 (RFC 9147 §5.8.3)
  CERTIFICATE: 11,
  SERVER_KEY_EXCHANGE: 12,
  CERTIFICATE_REQUEST: 13,
  SERVER_HELLO_DONE: 14,
  CERTIFICATE_VERIFY: 15,
  CLIENT_KEY_EXCHANGE: 16,
  FINISHED: 20,
  KEY_UPDATE: 24,
  CERTIFICATE_STATUS: 22,       // RFC 6066 §8 (TLS 1.2: the stapled OCSP response)
  COMPRESSED_CERTIFICATE: 25,   // RFC 8879
  MESSAGE_HASH: 254 // HRR flow marker
};

// RFC 8446 §4.1.3: special sentinel random that identifies a ServerHello as HelloRetryRequest
const TLS13_HRR_RANDOM = new Uint8Array([
  0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
  0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
  0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
  0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
]);

const TLS_EXT = {
  SERVER_NAME: 0,
  MAX_FRAGMENT_LENGTH: 1,
  STATUS_REQUEST: 5,
  SUPPORTED_GROUPS: 10,
  EC_POINT_FORMATS: 11,
  SIGNATURE_ALGORITHMS: 13,
  USE_SRTP: 14,
  HEARTBEAT: 15,
  ALPN: 16,
  SCT: 18,
  CLIENT_CERT_TYPE: 19,
  SERVER_CERT_TYPE: 20,
  PADDING: 21,
  EXTENDED_MASTER_SECRET: 23,
  COMPRESS_CERTIFICATE: 27,     // RFC 8879
  RECORD_SIZE_LIMIT: 28,        // RFC 8449
  SESSION_TICKET: 35,
  PRE_SHARED_KEY: 41,
  EARLY_DATA: 42,
  SUPPORTED_VERSIONS: 43,
  COOKIE: 44,
  PSK_KEY_EXCHANGE_MODES: 45,
  CERTIFICATE_AUTHORITIES: 47,
  OID_FILTERS: 48,
  POST_HANDSHAKE_AUTH: 49,
  SIGNATURE_ALGORITHMS_CERT: 50,
  KEY_SHARE: 51,
  CONNECTION_ID: 54,            // RFC 9146 (DTLS)
  RENEGOTIATION_INFO: 0xFF01
};

/* =============================== Small utils ============================== */

function toU8(x) {
  if (x == null) return new Uint8Array(0);
  if (x instanceof Uint8Array) return x;
  if (typeof x === 'string') return (new TextEncoder()).encode(x);
  return new Uint8Array(0);
}

/* ============================ Binary write helpers ============================ */
function w_u8(buf, off, v) {
  buf[off++] = v & 0xFF;
  return off;
}

function w_u16(buf, off, v) {
  buf[off++] = (v >>> 8) & 0xFF;
  buf[off++] = v & 0xFF;
  return off;
}

function w_u24(buf, off, v) {
  buf[off++] = (v >>> 16) & 0xFF;
  buf[off++] = (v >>> 8) & 0xFF;
  buf[off++] = v & 0xFF;
  return off;
}

function w_u48(buf, off, v) {
  let hi = Math.floor(v / 0x100000000);
  let lo = v >>> 0;
  buf[off++] = (hi >>> 8) & 0xFF;
  buf[off++] = hi & 0xFF;
  buf[off++] = (lo >>> 24) & 0xFF;
  buf[off++] = (lo >>> 16) & 0xFF;
  buf[off++] = (lo >>> 8) & 0xFF;
  buf[off++] = lo & 0xFF;
  return off;
}

/**
 * 64-bit big-endian write. Split into two 32-bit halves rather than using
 * BigInt: DTLS epochs and sequence numbers are both far below 2^53, so Number
 * arithmetic is exact here and roughly an order of magnitude faster.
 */
function w_u64(buf, off, v) {
  let hi = Math.floor(v / 0x100000000);
  let lo = v >>> 0;
  buf[off++] = (hi >>> 24) & 0xFF;
  buf[off++] = (hi >>> 16) & 0xFF;
  buf[off++] = (hi >>>  8) & 0xFF;
  buf[off++] = (hi       ) & 0xFF;
  buf[off++] = (lo >>> 24) & 0xFF;
  buf[off++] = (lo >>> 16) & 0xFF;
  buf[off++] = (lo >>>  8) & 0xFF;
  buf[off++] = (lo       ) & 0xFF;
  return off;
}

function w_bytes(buf, off, b) {
  buf.set(b, off);
  return off + b.length;
}

/* ============================ Binary read helpers ============================ */

/**
 * Parse error carrying the TLS alert description to send.
 * The session layer catches these at its single parse entry point and
 * converts them into a fatal alert (default: decode_error, RFC 8446 §6.2).
 * Keeping the alert code ON the error keeps wire.js policy-free — it only
 * states WHAT is malformed; the session decides to abort.
 */
function parseError(msg, alertDesc) {
  let e = new Error(msg);
  e.alertDesc = (alertDesc === undefined) ? TLS_ALERT.DECODE_ERROR : alertDesc;
  return e;
}

function r_u8(buf, off) {
  if (off + 1 > buf.length) throw parseError('truncated u8 at ' + off);
  return [buf[off++] >>> 0, off];
}

function r_u16(buf, off) {
  if (off + 2 > buf.length) throw parseError('truncated u16 at ' + off);
  let v = ((buf[off] << 8) | buf[off + 1]) >>> 0;
  return [v, off + 2];
}

function r_u24(buf, off) {
  if (off + 3 > buf.length) throw parseError('truncated u24 at ' + off);
  let v = ((buf[off] << 16) | (buf[off + 1] << 8) | buf[off + 2]) >>> 0;
  return [v, off + 3];
}

function r_bytes(buf, off, n) {
  if (off + n > buf.length) throw parseError('truncated field: need ' + n + ' bytes at ' + off + ', have ' + (buf.length - off));
  let slice;
  if (buf instanceof Uint8Array) {
    // real slice from Uint8Array
    slice = buf.slice(off, off + n);
  } else if (typeof Buffer !== "undefined" && Buffer.isBuffer && Buffer.isBuffer(buf)) {
    // Node Buffer slice returns view, copy to Uint8Array
    let tmp = buf.slice(off, off + n);
    slice = new Uint8Array(tmp);
  } else if (Array.isArray(buf)) {
    // plain array
    let tmp = buf.slice(off, off + n);
    slice = new Uint8Array(tmp);
  } else {
    throw new Error("r_bytes: unsupported buffer type " + (typeof buf));
  }
  return [slice, off + n];
}


/* ================================= Vectors ================================= */
function veclen(lenBytes, inner) {
  let out, off = 0;

  if (lenBytes === 1) {
    out = new Uint8Array(1 + inner.length);
    off = w_u8(out, off, inner.length);
    off = w_bytes(out, off, inner);
    return out;
  }

  if (lenBytes === 2) {
    out = new Uint8Array(2 + inner.length);
    off = w_u16(out, off, inner.length);
    off = w_bytes(out, off, inner);
    return out;
  }

  if (lenBytes === 3) {
    out = new Uint8Array(3 + inner.length);
    off = w_u24(out, off, inner.length);
    off = w_bytes(out, off, inner);
    return out;
  }

  throw new Error('veclen only supports 1/2/3');
}

/**
 * A list of fixed-size items — u8 or u16 each — in a vector that fills the
 * extension exactly (RFC 8446 §3.4): declared length = what follows it, a
 * whole number of items, at least `min` of them (the vector's floor:
 * `<2..2^16-2>` is one u16 item). One reader for every such list, since each
 * decoder had its own loop that read past the declared length, accepted an
 * odd length, an empty list, or bytes after it.
 */
function readItemList(data, lenBytes, itemBytes, min, name) {
  let n, off;
  [n, off] = lenBytes === 1 ? r_u8(data, 0) : r_u16(data, 0);
  if (off + n !== data.length) throw parseError(name + ': list of ' + n + ' bytes in an extension of ' + (data.length - off));
  if (n % itemBytes !== 0) throw parseError(name + ': list of ' + n + ' bytes, not a whole number of items');
  if (n / itemBytes < min) throw parseError(name + ': empty list');
  let out = [];
  for (let i = 0; i < n; i += itemBytes) {
    out.push(itemBytes === 2 ? ((data[off + i] << 8) | data[off + i + 1]) >>> 0 : data[off + i]);
  }
  return out;
}

function readVec(buf, off, lenBytes) {
  let n, off2 = off;

  if (lenBytes === 1) {
    [n, off2] = r_u8(buf, off2);
  } else if (lenBytes === 2) {
    [n, off2] = r_u16(buf, off2);
  } else {
    [n, off2] = r_u24(buf, off2);
  }

  let b;
  [b, off2] = r_bytes(buf, off2, n);
  return [b, off2];
}

/* =========================== Extensions registry =========================== */
let exts = {};

// Predeclare wanted entries
exts.SERVER_NAME = { encode: null, decode: null };
exts.SUPPORTED_VERSIONS = { encode: null, decode: null };
exts.SUPPORTED_GROUPS = { encode: null, decode: null };
exts.EC_POINT_FORMATS = { encode: null, decode: null };
exts.SIGNATURE_ALGORITHMS = { encode: null, decode: null };
exts.PSK_KEY_EXCHANGE_MODES = { encode: null, decode: null };
exts.KEY_SHARE = { encode: null, decode: null };
exts.ALPN = { encode: null, decode: null };
exts.COOKIE = { encode: null, decode: null };
exts.RENEGOTIATION_INFO = { encode: null, decode: null };
exts.SESSION_TICKET = { encode: null, decode: null };
exts.EXTENDED_MASTER_SECRET = { encode: null, decode: null };
exts.CERTIFICATE_AUTHORITIES = { encode: null, decode: null };
exts.COMPRESS_CERTIFICATE = { encode: null, decode: null };
exts.STATUS_REQUEST = { encode: null, decode: null };

/* ---------------------- STATUS_REQUEST (5) ---------------------- */
// RFC 6066 §8. Three places, three bodies:
//   ClientHello:       CertificateStatusRequest — status_type ocsp(1),
//                      responder_id_list<0..2^16-1>, request_extensions<0..2^16-1>
//   ServerHello (1.2): empty — "a CertificateStatus message follows"
//   CertificateEntry (1.3, RFC 8446 §4.4.2.1): CertificateStatus itself
// Encoded from { ocsp: true } (the request with empty lists, as every
// browser sends it) or a raw body; decoded to { status_type } or {} when
// empty. Unknown status types are not an error: the server just does not
// answer them.
exts.STATUS_REQUEST.encode = function (value) {
  if (value instanceof Uint8Array) return value;
  if (value && value.ocsp) return new Uint8Array([1, 0, 0, 0, 0]);
  return new Uint8Array(0);
};
// RFC 6066 §8. In a ServerHello (TLS 1.2) the extension_data is empty: a
// bare "a CertificateStatus follows". In a ClientHello, a
// CertificateStatusRequest: status_type, then for ocsp(1) responder_id_list
// <0..2^16-1> and request_extensions<0..2^16-1>, and nothing after them. Bytes
// left over were taken as an offer all the same.
exts.STATUS_REQUEST.decode = function (data, kind) {
  if (kind === 'server_hello') {
    if (data.length !== 0) throw parseError('status_request: ' + data.length + ' bytes in a ServerHello, which carries none');
    return {};
  }
  // Elsewhere (a TLS 1.3 Certificate entry holds a CertificateStatus, read
  // by parse_certificate_status; a CertificateRequest's is empty).
  if (kind !== 'client_hello') return data.length === 0 ? {} : { status_type: data[0] };
  if (data.length === 0) throw parseError('status_request: empty');
  if (data[0] === 1) {
    let off = 1;
    for (let v = 0; v < 2; v++) {
      if (off + 2 > data.length) throw parseError('status_request: truncated');
      off += 2 + ((data[off] << 8) | data[off + 1]);
      if (off > data.length) throw parseError('status_request: truncated');
    }
    if (off !== data.length) throw parseError('status_request: ' + (data.length - off) + ' trailing bytes');
  }
  return { status_type: data[0] };
};

/* ---------------------- COMPRESS_CERTIFICATE (27) ---------------------- */
// RFC 8879 §3: CertificateCompressionAlgorithm algorithms<2..2^8-2> — a
// one-byte length, then 16-bit codes.
exts.COMPRESS_CERTIFICATE.encode = function (value) {
  let list = Array.isArray(value) ? value : [];
  let out = new Uint8Array(1 + list.length * 2);
  out[0] = list.length * 2;
  for (let i = 0; i < list.length; i++) w_u16(out, 1 + i * 2, list[i]);
  return out;
};
exts.COMPRESS_CERTIFICATE.decode = function (data) {
  if (data.length < 1) throw parseError('compress_certificate: empty');
  let n = data[0];
  if (n < 2 || n % 2 !== 0 || 1 + n !== data.length) throw parseError('compress_certificate: bad length');
  let out = [];
  for (let i = 1; i < 1 + n; i += 2) out.push((data[i] << 8) | data[i + 1]);
  return out;
};

/* ---------------------- CERTIFICATE_AUTHORITIES (47) ---------------------- */
// RFC 8446 §4.2.4: DistinguishedName authorities<3..2^16-1> — the list is
// declared non-empty by the grammar itself, so an empty list is a peer
// encoding bug and must be rejected as decode_error (BoGo:
// RejectEmptyCertificateAuthorities).
exts.CERTIFICATE_AUTHORITIES.decode = function (data) {
  let off = 0;
  let list;
  [list, off] = readVec(data, off, 2);
  if (off !== data.length) throw parseError('trailing data after certificate_authorities');
  if (list.length === 0) throw parseError('empty certificate_authorities list');

  let out = [];
  let o2 = 0;
  while (o2 < list.length) {
    let dn;
    [dn, o2] = readVec(list, o2, 2);
    if (dn.length === 0) throw parseError('empty DistinguishedName in certificate_authorities');
    out.push(dn);
  }
  return out;
};

/* ------------------------------ USE_SRTP (14) ------------------------------ */
/*
 * RFC 5764 §4.1.1:
 *   struct {
 *     SRTPProtectionProfiles SRTPProtectionProfiles;   // uint16 list, vector<2>
 *     opaque srtp_mki<0..255>;
 *   } UseSRTPData;
 *
 * The ClientHello carries every profile it accepts; the ServerHello (TLS 1.2)
 * or EncryptedExtensions (TLS 1.3) carries exactly one. The MKI is opaque to
 * the handshake and is simply carried through.
 */
exts.USE_SRTP = { encode: null, decode: null };

exts.USE_SRTP.encode = function (value) {
  let profiles = (value && value.profiles) ? value.profiles : [];
  let mki = toU8((value && value.mki) ? value.mki : new Uint8Array(0));
  if (mki.length > 255) throw parseError('use_srtp MKI longer than 255 bytes');

  let out = new Uint8Array(2 + profiles.length * 2 + 1 + mki.length);
  let off = 0;
  off = w_u16(out, off, profiles.length * 2);
  for (let i = 0; i < profiles.length; i++) off = w_u16(out, off, profiles[i] & 0xFFFF);
  off = w_u8(out, off, mki.length);
  w_bytes(out, off, mki);
  return out;
};

exts.USE_SRTP.decode = function (data) {
  let off = 0;
  let listLen;
  [listLen, off] = r_u16(data, off);
  // The list is a vector of uint16, so an odd length is malformed.
  if (listLen % 2 !== 0) throw parseError('use_srtp profile list has odd length');
  if (off + listLen > data.length) throw parseError('use_srtp profile list overruns the extension');

  let profiles = [];
  let end = off + listLen;
  while (off < end) {
    let p;
    [p, off] = r_u16(data, off);
    profiles.push(p);
  }

  let mkiLen;
  [mkiLen, off] = r_u8(data, off);
  if (off + mkiLen > data.length) throw parseError('use_srtp MKI overruns the extension');
  let mki;
  [mki, off] = r_bytes(data, off, mkiLen);

  return { profiles: profiles, mki: mki };
};

/* ------------------------------ SERVER_NAME (0) ------------------------------ */
exts.SERVER_NAME.encode = function (value) {
  // Server-side acknowledgement: a zero-length body, no ServerNameList.
  // Mirrors the decoder's asymmetry (RFC 6066 §3 / RFC 8446 §4.4.2) so the
  // extension can round-trip in both directions through one implementation.
  if (value === null || value === undefined || value === "") {
    return new Uint8Array(0);
  }

  let host = toU8(value);

  // one name: type(1)=0, len(2), bytes
  const inner = new Uint8Array(1 + 2 + host.length);
  let off = 0;

  off = w_u8(inner, off, 0);
  off = w_u16(inner, off, host.length);
  off = w_bytes(inner, off, host);

  // ServerNameList is vector<2>
  return veclen(2, inner);
};

exts.SERVER_NAME.decode = function (data) {
  // The extension is ASYMMETRIC (RFC 6066 §3, RFC 8446 §4.4.2):
  //
  //   client → server : a full ServerNameList (host_name entries)
  //   server → client : a COMPLETELY EMPTY extension — zero-length body — sent
  //                     in EncryptedExtensions purely to acknowledge that the
  //                     name was understood. There is no ServerNameList in
  //                     this direction at all.
  //
  // Decoding both directions with one reader meant the acknowledgement was
  // parsed as a truncated list ("truncated u16 at 0") and a perfectly legal
  // handshake was rejected. An empty body is not a malformed list; it is the
  // other half of the grammar.
  if (!data || data.length === 0) return null;

  // From a client: server_name_list<1..2^16-1> filling the extension, each
  // name non-empty (HostName<1..2^16-1>), at most one of each name_type
  // (RFC 6066 §3). A list cut short, overrunning, with bytes after it, an
  // empty host_name or two of them were all taken.
  let off = 0;
  let list;
  [list, off] = readVec(data, off, 2);
  if (off !== data.length) throw parseError('server_name: bytes after the server_name_list');
  if (list.length === 0) throw parseError('server_name: empty server_name_list');

  let off2 = 0;
  let host = "";
  let seenTypes = {};

  while (off2 < list.length) {
    let typ;
    [typ, off2] = r_u8(list, off2);

    let l;
    [l, off2] = r_u16(list, off2);

    let v;
    [v, off2] = r_bytes(list, off2, l);

    if (seenTypes[typ]) throw parseError('server_name: two names of type ' + typ);
    seenTypes[typ] = true;
    if (typ === 0) {
      if (l === 0) throw parseError('server_name: empty host_name');
      host = (new TextDecoder()).decode(v);
    }
  }

  // Return just the value (string), not {host: ...}
  return host;
};

/* --------------------------- SUPPORTED_VERSIONS (43) --------------------------- */
exts.SUPPORTED_VERSIONS.encode = function (value) {
  // ServerHello form: selected (number)
  if (typeof value === 'number') {
    const out = new Uint8Array(2);
    let off = 0;
    off = w_u16(out, off, value);
    return out;
  }

  // ClientHello form: array of versions
  let arr = Array.isArray(value) ? value : [TLS_VERSION.TLS1_3, TLS_VERSION.TLS1_2];

  const body = new Uint8Array(1 + arr.length * 2);
  let off2 = 0;

  off2 = w_u8(body, off2, arr.length * 2);
  for (let i = 0; i < arr.length; i++) {
    off2 = w_u16(body, off2, arr[i]);
  }
  return body;
};

exts.SUPPORTED_VERSIONS.decode = function (data, kind) {
  // ClientHello form: versions<2..254>, one u16 each.
  if (kind === 'client_hello') return readItemList(data, 1, 2, 1, 'supported_versions');
  // ServerHello / HelloRetryRequest form: selected_version, 2 bytes.
  if (data.length !== 2) throw parseError('supported_versions: selected_version of ' + data.length + ' bytes');
  return [((data[0] << 8) | data[1]) >>> 0];
};

/* ---------------------------- SUPPORTED_GROUPS (10) ---------------------------- */
exts.SUPPORTED_GROUPS.encode = function (value) {
  let groups = Array.isArray(value) && value.length>0 ? value : [23, 29]; // secp256r1, x25519

  const body = new Uint8Array(2 + groups.length * 2);
  let off = 0;

  off = w_u16(body, off, groups.length * 2);
  for (let i = 0; i < groups.length; i++) {
    off = w_u16(body, off, groups[i]);
  }
  return body;
};

exts.SUPPORTED_GROUPS.decode = function (data) {
  return readItemList(data, 2, 2, 1, 'supported_groups');   // named_group_list<2..2^16-1>
};

/* ---------------------------- EC_POINT_FORMATS (11) ---------------------------- */
// RFC 8422 §5.1.2: ECPointFormat ec_point_format_list<1..2^8-1>, one byte per
// format. 0 is uncompressed — the only format TLS 1.2 still uses, and the one
// every list must contain.
exts.EC_POINT_FORMATS.encode = function (value) {
  let formats = Array.isArray(value) && value.length > 0 ? value : [0];
  return veclen(1, new Uint8Array(formats));
};

exts.EC_POINT_FORMATS.decode = function (data) {
  let off = 0;
  let list;
  [list, off] = readVec(data, off, 1);
  if (off !== data.length) throw parseError('trailing data after ec_point_formats');
  if (list.length === 0) throw parseError('empty ec_point_formats list');
  return Array.from(list); // array of point formats
};

/* -------------------------- SIGNATURE_ALGORITHMS (13) -------------------------- */
exts.SIGNATURE_ALGORITHMS.encode = function (value) {
  // A codec encodes what it is handed; the set of signature schemes is policy
  // and belongs to signing.js (default_signature_schemes), not here. The old
  // hardcoded fallback silently replaced a caller's real list whenever the
  // value arrived empty — the same class of bug as the cipher_suites fallback
  // that was removed from build_hello. Fail loudly instead.
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error('SIGNATURE_ALGORITHMS.encode requires a non-empty scheme list');
  }
  let algs = value;

  const body = new Uint8Array(2 + algs.length * 2);
  let off = 0;

  off = w_u16(body, off, algs.length * 2);
  for (let i = 0; i < algs.length; i++) {
    off = w_u16(body, off, algs[i]);
  }
  return body;
};

exts.SIGNATURE_ALGORITHMS.decode = function (data) {
  // supported_signature_algorithms<2..2^16-2>: an empty or odd list was taken.
  return readItemList(data, 2, 2, 1, 'signature_algorithms');
};

/* ------------------------ PSK_KEY_EXCHANGE_MODES (45) ------------------------ */
exts.PSK_KEY_EXCHANGE_MODES.encode = function (value) {
  let modes = Array.isArray(value) ? value : [1]; // 0=psk_ke, 1=psk_dhe_ke

  const body = new Uint8Array(1 + modes.length);
  let off = 0;

  off = w_u8(body, off, modes.length);
  for (let i = 0; i < modes.length; i++) {
    off = w_u8(body, off, modes[i]);
  }
  return body;
};

exts.PSK_KEY_EXCHANGE_MODES.decode = function (data) {
  return readItemList(data, 1, 1, 1, 'psk_key_exchange_modes');   // ke_modes<1..255>
};

/* ------------------------------- PRE_SHARED_KEY (41) ------------------------------- */
exts.PRE_SHARED_KEY = { encode: null, decode: null };

/**
 * Encode pre_shared_key for ClientHello.
 * value = { identities: [{identity, age}], binders: [Uint8Array] }
 * For ServerHello: value = { selected: number }
 */
exts.PRE_SHARED_KEY.encode = function (value) {
  if (typeof value.selected === 'number') {
    // ServerHello: just selected_identity (u16)
    let out = new Uint8Array(2);
    w_u16(out, 0, value.selected);
    return out;
  }

  // ClientHello: identities + binders
  let identities = value.identities || [];
  let binders = value.binders || [];

  // Build identities list
  let idParts = [];
  for (let i = 0; i < identities.length; i++) {
    let id = identities[i].identity;
    if (!(id instanceof Uint8Array)) id = new Uint8Array(id);
    let age = identities[i].age || 0;
    let entry = new Uint8Array(2 + id.length + 4);
    let off = 0;
    off = w_u16(entry, off, id.length);
    off = w_bytes(entry, off, id);
    entry[off++] = (age >>> 24) & 0xff;
    entry[off++] = (age >>> 16) & 0xff;
    entry[off++] = (age >>> 8) & 0xff;
    entry[off++] = age & 0xff;
    idParts.push(entry);
  }
  let idList = concatUint8Arrays(idParts);
  let idVec = veclen(2, idList);

  // Build binders list
  let binderParts = [];
  for (let i = 0; i < binders.length; i++) {
    let b = binders[i];
    if (!(b instanceof Uint8Array)) b = new Uint8Array(b);
    let entry = new Uint8Array(1 + b.length);
    entry[0] = b.length;
    entry.set(b, 1);
    binderParts.push(entry);
  }
  let binderList = concatUint8Arrays(binderParts);
  let binderVec = veclen(2, binderList);

  return concatUint8Arrays([idVec, binderVec]);
};

exts.PRE_SHARED_KEY.decode = function (data) {
  let off = 0;

  // Try ServerHello (2 bytes = selected_identity)
  if (data.length === 2) {
    let sel;
    [sel, off] = r_u16(data, off);
    return { selected: sel };
  }

  // ClientHello: identities<7..2^16-1>, then binders<33..2^16-1>, which
  // fill the rest exactly (RFC 8446 §4.2.11): PskIdentity is identity<1..>
  // and a 4-byte age; PskBinderEntry<32..255>.
  let idLen;
  [idLen, off] = r_u16(data, off);
  let idEnd = off + idLen;
  if (idEnd > data.length) throw parseError('pre_shared_key: identities overrun the extension');
  let identities = [];
  while (off < idEnd) {
    let idL;
    [idL, off] = r_u16(data, off);
    if (idL === 0) throw parseError('pre_shared_key: empty identity');
    if (off + idL + 4 > idEnd) throw parseError('pre_shared_key: an identity overruns the list');
    let identity;
    [identity, off] = r_bytes(data, off, idL);
    let age = (data[off] << 24) | (data[off+1] << 16) | (data[off+2] << 8) | data[off+3];
    off += 4;
    identities.push({ identity: identity, age: age >>> 0 });
  }
  if (identities.length === 0) throw parseError('pre_shared_key: no identities');

  let binderLen;
  [binderLen, off] = r_u16(data, off);
  let binderEnd = off + binderLen;
  if (binderEnd !== data.length) throw parseError('pre_shared_key: binders do not fill the extension');
  let binders = [];
  while (off < binderEnd) {
    let bL;
    [bL, off] = r_u8(data, off);
    if (bL < 32) throw parseError('pre_shared_key: binder of ' + bL + ' bytes, fewer than 32');
    if (off + bL > binderEnd) throw parseError('pre_shared_key: a binder overruns the list');
    let binder;
    [binder, off] = r_bytes(data, off, bL);
    binders.push(binder);
  }

  return { identities: identities, binders: binders };
};

/* --------------------------------- KEY_SHARE (51) -------------------------------- */
exts.KEY_SHARE.encode = function (value) {
  // ServerHello form: { group:number, key_exchange:Uint8Array }
  if (value && typeof value.group === 'number' && value.key_exchange) {
    let ke = toU8(value.key_exchange);

    const out = new Uint8Array(2 + 2 + ke.length);
    let off = 0;

    off = w_u16(out, off, value.group);
    off = w_u16(out, off, ke.length);
    off = w_bytes(out, off, ke);

    return out;
  }

  // ClientHello form: [{ group:number, key_exchange:Uint8Array }, ...]
  let list = Array.isArray(value) ? value : [];

  let parts = [];
  for (let i = 0; i < list.length; i++) {
    let e = list[i];
    let ke2 = toU8(e.key_exchange || new Uint8Array(0));

    const ent = new Uint8Array(2 + 2 + ke2.length);
    let o2 = 0;

    o2 = w_u16(ent, o2, e.group >>> 0);
    o2 = w_u16(ent, o2, ke2.length);
    o2 = w_bytes(ent, o2, ke2);

    parts.push(ent);
  }

  return veclen(2, concatUint8Arrays(parts));
};

// `kind` — the message the extension is in ('client_hello', 'server_hello';
// parse_hello passes it) — decides the form; the three forms cannot be told
// apart by length. An empty client_shares, which RFC 8446 §4.2.8 allows ("in
// order to request group selection from the server, at the cost of an
// additional round trip"), is two bytes [00 00]: read as a HelloRetryRequest's
// NamedGroup it became a share for group 0x0000, refused illegal_parameter
// (not in supported_groups) — where the client asked for a HelloRetryRequest.
// Scanners enumerate a server's groups exactly so; every probe failed.
exts.KEY_SHARE.decode = function (data, kind) {
  if (kind === 'client_hello') return decode_client_shares(data);
  // HelloRetryRequest form: just NamedGroup (2 bytes, no key_exchange)
  if (data.length === 2) {
    let g, off = 0;
    [g, off] = r_u16(data, off);
    return [{ group: g, key_exchange: new Uint8Array(0) }];
  }

  // Try ServerHello form: group(2) + len(2) + key
  if (data.length >= 4) {
    let g, off = 0;
    [g, off] = r_u16(data, off);

    let l;
    [l, off] = r_u16(data, off);

    if (4 + l === data.length) {
      let ke;
      [ke, off] = r_bytes(data, off, l);
      // Two fields required → return object
      return [{ group: g, key_exchange: ke }];
    }
  }

  return decode_client_shares(data);
};

// ClientHello form: vector<2> of KeyShareEntry, exactly filling the extension.
function decode_client_shares(data) {
  let off2 = 0;
  let listBytes;
  [listBytes, off2] = r_u16(data, off2);

  let end = off2 + listBytes;
  if (end !== data.length) throw parseError('key_share: client_shares length does not match the extension');
  let out = [];

  while (off2 < end) {
    let g2;
    [g2, off2] = r_u16(data, off2);

    let l2;
    [l2, off2] = r_u16(data, off2);

    let ke2;
    [ke2, off2] = r_bytes(data, off2, l2);

    out.push({ group: g2, key_exchange: ke2 });
  }
  if (off2 !== end) throw parseError('key_share: an entry overruns client_shares');

  return out; // array of entries
}

/* ------------------------------------ ALPN (16) ----------------------------------- */
exts.ALPN.encode = function (value) {
  let list = Array.isArray(value) ? value : [];

  let total = 2; // vec16 length
  let items = [];

  for (let i = 0; i < list.length; i++) {
    let p = toU8(list[i]);
    items.push(p);
    total += 1 + p.length;
  }

  const out = new Uint8Array(total);
  let off = 0;

  off = w_u16(out, off, total - 2);
  for (let j = 0; j < items.length; j++) {
    off = w_u8(out, off, items[j].length);
    off = w_bytes(out, off, items[j]);
  }

  return out;
};

exts.ALPN.decode = function (data) {
  let off = 0;
  let n;
  [n, off] = r_u16(data, off);

  let end = off + n;
  if (end > data.length) throw parseError('ALPN list length exceeds extension body');
  if (end < data.length) throw parseError('trailing data after ALPN protocol list');
  if (n === 0) throw parseError('ALPN: empty protocol_name_list');   // <2..2^16-1>

  let out = [];

  while (off < end) {
    let l;
    [l, off] = r_u8(data, off);

    // RFC 7301 §3.1 declares ProtocolName<1..2^8-1>: the vector's lower bound
    // is 1, so a zero-length name is a grammar violation rather than an empty
    // string. Accepting it produced a phantom "" protocol that could then be
    // negotiated, and left the list length inconsistent with its contents.
    if (l === 0) throw parseError('ALPN protocol name of zero length');
    if (off + l > end) throw parseError('ALPN protocol name overruns the list');

    let v;
    [v, off] = r_bytes(data, off, l);

    out.push((new TextDecoder()).decode(v));
  }

  return out; // array of protocol strings
};

/* ----------------------------- RENEGOTIATION_INFO (FF01) ----------------------------- */
exts.RENEGOTIATION_INFO.encode = function (value) {
  // value is Uint8Array of renegotiated_connection data
  let rb = toU8(value || new Uint8Array(0));
  return veclen(1, rb);
};

exts.RENEGOTIATION_INFO.decode = function (data) {
  let off = 0;
  let v;
  [v, off] = readVec(data, off, 1);
  if (off !== data.length) throw parseError('renegotiation_info: bytes after renegotiated_connection');
  return v; // return raw bytes (Uint8Array)
};

/* -------------------------------- COOKIE (44) -------------------------------- */
exts.COOKIE.encode = function (value) {
  let v = toU8(value || new Uint8Array(0));
  return veclen(2, v);
};

exts.COOKIE.decode = function (data) {
  let off = 0;
  let v;
  [v, off] = readVec(data, off, 2);
  if (off !== data.length || v.length === 0) throw parseError('cookie: not one non-empty cookie<1..2^16-1>');
  return v; // Uint8Array — opaque cookie
};

/* ---------------------------- SESSION_TICKET (35) ---------------------------- */
// RFC 5077. Both directions carry opaque bytes (not a length-prefixed vector).
//   ClientHello: empty = "I support tickets" / non-empty = "resume using this ticket"
//   ServerHello: empty = "I will send a NewSessionTicket" (never non-empty in ServerHello)
exts.SESSION_TICKET.encode = function (value) {
  return toU8(value || new Uint8Array(0));
};

exts.SESSION_TICKET.decode = function (data) {
  return data; // opaque bytes — caller interprets
};

/* -------------------------- EXTENDED_MASTER_SECRET (23) -------------------------- */
// RFC 7627. Both directions: empty body. Signals support for Extended Master Secret.
exts.EXTENDED_MASTER_SECRET.encode = function (value) {
  return new Uint8Array(0);
};

exts.EXTENDED_MASTER_SECRET.decode = function (data) {
  // "extension_data field ... is empty" (RFC 7627 §5.1).
  if (data && data.length !== 0) throw parseError('extended_master_secret with ' + data.length + ' bytes of data');
  return true; // presence is the signal
};
/* ============================= Extensions helpers ============================= */
function ext_name_by_code(code) {
  // best-effort pretty name
  for (let k in TLS_EXT) {
    if ((TLS_EXT[k] >>> 0) === (code >>> 0)) return k;
  }
  return 'EXT_' + code;
}

function build_extensions(list) {
  // list items may be {type:number|string, value:any, data?:Uint8Array}
  if (!list || !list.length) {
    const e = new Uint8Array(2);
    w_u16(e, 0, 0);
    return e;
  }

  let parts = [];
  let total = 2; // vec16

  for (let i = 0; i < list.length; i++) {
    let t = list[i].type;

    // allow symbolic name e.g. 'SERVER_NAME'
    if (typeof t === 'string') {
      t = TLS_EXT[t];
    }

    let payload;
    if (list[i].data) {
      payload = list[i].data;
    } else {
      // try registry
      let regKey = ext_name_by_code(t);
      let enc = exts[regKey] && exts[regKey].encode;
      payload = enc ? enc(list[i].value) : new Uint8Array(0);
    }

    const rec = new Uint8Array(4 + payload.length);
    let off = 0;

    off = w_u16(rec, off, t >>> 0);
    off = w_u16(rec, off, payload.length);
    off = w_bytes(rec, off, payload);

    parts.push(rec);
    total += rec.length;
  }

  const out = new Uint8Array(total);
  let off2 = 0;

  off2 = w_u16(out, off2, total - 2);

  for (let j = 0; j < parts.length; j++) {
    off2 = w_bytes(out, off2, parts[j]);
  }

  return out;
}

/**
 * Parse a bare extension LIST — the caller has already consumed the 2-byte
 * vector length and hands us exactly the list bytes.
 *
 * Two conventions exist in this file and mixing them is a real bug source:
 *   - Structures where the extensions vector ENDS the enclosing message
 *     (hello, EncryptedExtensions, NewSessionTicket) pass the buffer WITH the
 *     length prefix → use parse_extensions().
 *   - Structures where the vector is an inner field followed by more data, or
 *     where the caller already read the prefix (Certificate entries,
 *     CertificateRequest) → use parse_extension_list().
 * Both share this core so the duplicate/overflow rules apply identically.
 */
function parse_extension_list(buf, kind) {
  let off = 0;
  let out = [];
  let seen = {};   // RFC 8446 §4.2: "There MUST NOT be more than one extension of the same type"

  while (off < buf.length) {
    let t;
    [t, off] = r_u16(buf, off);

    let l;
    [l, off] = r_u16(buf, off);
    if (off + l > buf.length) throw parseError('extension body overflows extension list');

    let d;
    [d, off] = r_bytes(buf, off, l);

    if (seen[t] === true) {
      // decode_error (50), NOT illegal_parameter (47).
      //
      // RFC 8446 §4.2 says "There MUST NOT be more than one extension of the
      // same type ... Receivers MUST check for this and abort with an
      // 'illegal_parameter' alert", so 47 is a defensible reading and this
      // code used to send it. BoringSSL — and therefore BoGo, and therefore
      // most of the ecosystem that tests against it — treats a repeated
      // extension as a malformed extensions VECTOR rather than a bad parameter
      // value, and sends decode_error. Interoperating with deployed peers wins
      // over the letter of the sentence here.
      //
      // Left as an explicit note because the RFC text genuinely reads the other
      // way: without this comment the next person to check §4.2 will "fix" it
      // back and silently break the same seven tests again.
      throw parseError('duplicate extension type ' + t, TLS_ALERT.DECODE_ERROR);
    }
    seen[t] = true;

    let name = ext_name_by_code(t);
    let dec = exts[name] && exts[name].decode;
    let val = dec ? dec(d, kind) : null;

    out.push({ type: t, name: name, data: d, value: val });
  }

  return out;
}

/**
 * Parse a length-prefixed extensions vector that ENDS the enclosing structure.
 * `buf` must START with the 2-byte vector length and contain nothing after it.
 */
function parse_extensions(buf, kind) {
  let off = 0;
  let n;
  [n, off] = r_u16(buf, off);

  let end = off + n;
  // The declared vector length must fit the buffer, and the buffer must not
  // carry trailing bytes past the vector — either way it's a framing error
  // in the peer's encoder (decode_error, RFC 8446 §6.2).
  if (end > buf.length) throw parseError('extensions vector length exceeds body');
  if (end < buf.length) throw parseError('trailing data after extensions vector');

  return parse_extension_list(buf.subarray(off, end), kind);
}


/* ================================ Hello I/O ================================ */
function build_hello(params) {
  params = params || {};
  let kind = params.kind;

  let isDtls = (params.cookie !== undefined) ||
               (params.version !== undefined && (params.version & 0xFF00) === 0xFE00);
  let legacy_version = isDtls ? DTLS_VERSION.DTLS1_2 : TLS_VERSION.TLS1_2;

  let sid = toU8(params.session_id || "");
  if (sid.length > 32) sid = sid.subarray(0, 32);

  let extsBuf = build_extensions(params.extensions || []);

  if (kind === 'client') {
    // A codec encodes what it is handed; it must not invent policy. This
    // used to fall back to a hardcoded suite list, which silently replaced the
    // caller's configuration whenever the field name didn't line up — the
    // exact failure the `cipher_suites` plural fix elsewhere was chasing. Fail
    // loudly instead, so a wiring mistake surfaces at the call site.
    let cs = params.cipher_suites;
    if (!Array.isArray(cs) || cs.length === 0) {
      throw new Error('build_hello: ClientHello requires a non-empty cipher_suites array');
    }

    const csBlock = new Uint8Array(2 + cs.length * 2);
    let o = 0;
    o = w_u16(csBlock, o, cs.length * 2);
    for (let i = 0; i < cs.length; i++) {
      o = w_u16(csBlock, o, cs[i]);
    }

    let comp = params.legacy_compression || [0]; // for TLS1.3 must be [0]
    const compBlock = new Uint8Array(1 + comp.length);
    let oc = 0;
    oc = w_u8(compBlock, oc, comp.length);
    for (let j = 0; j < comp.length; j++) {
      oc = w_u8(compBlock, oc, comp[j]);
    }

    // DTLS cookie field (between session_id and cipher_suites)
    let cookieBuf = null;
    if (params.cookie !== undefined) {
      let cookie = toU8(params.cookie);
      cookieBuf = new Uint8Array(1 + cookie.length);
      cookieBuf[0] = cookie.length;
      if (cookie.length > 0) cookieBuf.set(cookie, 1);
    }

    const out = new Uint8Array(
      2 + 32 + 1 + sid.length +
      (cookieBuf ? cookieBuf.length : 0) +
      csBlock.length + compBlock.length + extsBuf.length
    );

    let off = 0;
    off = w_u16(out, off, legacy_version);
    off = w_bytes(out, off, params.random);
    off = w_u8(out, off, sid.length);
    off = w_bytes(out, off, sid);
    if (cookieBuf) off = w_bytes(out, off, cookieBuf);
    off = w_bytes(out, off, csBlock);
    off = w_bytes(out, off, compBlock);
    off = w_bytes(out, off, extsBuf);

    return out;
  }

  if (kind === 'server') {
    let cipher_suite = (typeof params.cipher_suite === 'number') ? params.cipher_suite : 0x1301;

    const out2 = new Uint8Array(2 + 32 + 1 + sid.length + 2 + 1 + extsBuf.length);
    let off2 = 0;

    off2 = w_u16(out2, off2, legacy_version);
    off2 = w_bytes(out2, off2, params.random);
    off2 = w_u8(out2, off2, sid.length);
    off2 = w_bytes(out2, off2, sid);
    off2 = w_u16(out2, off2, cipher_suite);
    off2 = w_u8(out2, off2, 0); // compression method = 0
    off2 = w_bytes(out2, off2, extsBuf);

    return out2;
  }

  throw new Error('build_hello: kind must be "client" or "server"');
}

function parse_hello(params) {
  let hsType = params.kind;
  let body = params.body;
  let isClient = (hsType === 'client' || hsType === TLS_MESSAGE_TYPE.CLIENT_HELLO || hsType === 'client_hello');
  let off = 0;

  // --- shared fields ---
  let legacy_version; [legacy_version, off] = r_u16(body, off);
  let random;         [random,         off] = r_bytes(body, off, 32);
  let sidLen;         [sidLen,         off] = r_u8(body, off);
  // legacy_session_id<0..32> (RFC 8446 §4.1.2, RFC 5246 §7.4.1.2).
  if (sidLen > 32) throw parseError('session_id of ' + sidLen + ' bytes, more than 32');
  let session_id;     [session_id,     off] = r_bytes(body, off, sidLen);

  let cipher_suites = [];
  let legacy_compression = [];
  let type = isClient ? 'client_hello' : 'server_hello';

  // DTLS or TLS: the transport's to say (params.dtls), not the hello's — a
  // TLS ClientHello with legacy_version (254,254) was read as a DTLS one, a
  // cookie field looked for where the cipher suites are: decode_error, for a
  // hello that offers TLS 1.2. Guessed from the version only when the caller
  // does not say.
  let dtls_cookie = null;
  let isDTLS = (typeof params.dtls === 'boolean') ? params.dtls : (legacy_version & 0xFF00) === 0xFE00;

  if (isClient) {
    // --- ClientHello ---
    // DTLS ClientHello has a cookie field between session_id and cipher_suites
    if (isDTLS) {
      let cookieLen; [cookieLen, off] = r_u8(body, off);
      if (cookieLen > 0) {
        [dtls_cookie, off] = r_bytes(body, off, cookieLen);
      }
    }

    // cipher_suites<2..2^16-2> (RFC 8446 §4.1.2, RFC 5246 §7.4.1.2): never
    // empty, whole suites only, inside the message. An empty list was taken
    // (and the server, with nothing to choose, sent nothing); an odd length
    // read a byte past it.
    // (params.lenient: a hello read to be fingerprinted — JA4 has a form
    // for an empty list — not to be answered.)
    let csLen; [csLen, off] = r_u16(body, off);
    if (off + csLen > body.length || (!params.lenient && (csLen < 2 || (csLen & 1) !== 0))) {
      throw parseError('ClientHello cipher_suites: length ' + csLen);
    }
    if (params.lenient) csLen -= csLen & 1;
    let csEnd = off + csLen;
    while (off < csEnd) {
      let cs; [cs, off] = r_u16(body, off);
      cipher_suites.push(cs);
    }

    let compLen; [compLen, off] = r_u8(body, off);
    for (let i = 0; i < compLen; i++) {
      let c; [c, off] = r_u8(body, off);
      legacy_compression.push(c);
    }

  } else {
    // --- ServerHello ---
    let cipher_suite; [cipher_suite, off] = r_u16(body, off);
    cipher_suites = [cipher_suite];

    let comp; [comp, off] = r_u8(body, off);
    legacy_compression = [comp];
  }

  // --- extensions (זהה לשני הצדדים, נעשה פעם אחת בלבד) ---
  let extensions = [];
  if (body.length > off) {
    let extRaw = body.subarray(off);
    extensions = parse_extensions(extRaw, type);
  }

  // --- version תמיד ערך יחיד ---
  let version = legacy_version;

  // --- החזרה ---
  return {
    type: type,                           // 'client_hello' / 'server_hello'
    legacy_version: legacy_version,       // single (u16)
    version: version,                     // single (u16)
    random: random,                       // single (Uint8Array(32))
    session_id: session_id,               // single (Uint8Array)
    dtls_cookie: dtls_cookie,             // Uint8Array or null (DTLS only)
    dtls: isDTLS,
    cipher_suites: cipher_suites,         // array
    legacy_compression: legacy_compression, // array
    extensions: extensions                // array
  };
}




function isVec2(u8){
  if (!(u8 instanceof Uint8Array) || u8.length < 2) return false;
  let len = (u8[0] << 8) | u8[1];
  return u8.length === 2 + len;
}

/* ===================== Certificate / CertificateVerify / Finished ===================== */

function build_certificate(params) {
  // Unified API:
  //   { version: TLS_VERSION.TLS1_2 | TLS_VERSION.TLS1_3,
  //     entries?: [ { cert: Uint8Array|string, extensions?: Uint8Array|ext-list } ],
  //     request_context?: Uint8Array|string,
  //     // backward-compat:
  //     certs?: [Uint8Array|string] }
  //
  // TLS 1.3 → מחזיר:  request_context (vec<1>) || certificate_list (vec<3> של [ cert(vec<3>) || extensions(vec<2>) ]*)
  // TLS 1.2 → מחזיר:  certificate_list (vec<3> של cert(vec<3>)*), מתעלם מ-extensions/request_context

  // NOTE the asymmetry with build_certificate_request, which defaults to
  // TLS1_3. Both defaults are kept as they were, because callers outside this
  // file may rely on them; every call site inside the library passes `version`
  // explicitly, so the default is never actually exercised here. What matters
  // is that the branch below asks is_tls13_wire(v), not v === TLS1_3 — the
  // mismatched defaults are what made the two messages in the SAME server
  // flight come out in two different encodings, which is why this stayed
  // hidden for so long.
  let v = params.version || TLS_VERSION.TLS1_2;

  // Normalize to entries[] always
  let entries = Array.isArray(params.entries) ? params.entries.slice() : null;
  if (!entries && Array.isArray(params.certs)) {
    // backward-compat: { certs:[...] } → entries:[{cert},...]
    entries = params.certs.map(function (c) { return { cert: c }; });
  }
  if (!entries) entries = [];

  if (is_tls13_wire(v)) {
    // Accept either spelling of the context field. build_tls_message callers
    // pass `certificate_request_context` (the RFC 8446 field name); this
    // builder originally read only `request_context`, so the value was
    // dropped without a word. Harmless during the initial handshake, where
    // the context is always empty — but post-handshake client authentication
    // is identified BY that context, so it would have failed silently.
    let ctx = toU8(params.request_context || params.certificate_request_context || new Uint8Array(0));

    let entryParts = [];
    for (let i = 0; i < entries.length; i++) {
      let certBytes = toU8(entries[i].cert || new Uint8Array(0));
      let certVec   = veclen(3, certBytes); // cert_data vec<3>

      let extRaw = entries[i].extensions;
      if (Array.isArray(extRaw)) {
        // list of ext objects → encode to vec<2>
        extRaw = build_extensions(extRaw);
      } else if (extRaw instanceof Uint8Array) {
        // already raw bytes; ensure it's vec<2>
        extRaw = isVec2 && isVec2(extRaw) ? extRaw : veclen(2, extRaw);
      } else {
        // no extensions
        extRaw = veclen(2, new Uint8Array(0));
      }

      entryParts.push(certVec, extRaw);
    }

    let ctxVec  = veclen(1, ctx);
    let listVec = veclen(3, concatUint8Arrays(entryParts));
    return concatUint8Arrays([ctxVec, listVec]);

  } else {
    // TLS 1.2: only certificate_list (vec<3> of cert(vec<3>)*), ignore per-entry extensions & request_context
    let certListParts = [];
    for (let j = 0; j < entries.length; j++) {
      let c = toU8(entries[j].cert || new Uint8Array(0));
      certListParts.push(veclen(3, c));
    }
    return veclen(3, concatUint8Arrays(certListParts));
  }
}

/* ------------------------ CompressedCertificate ------------------------ */
// RFC 8879 §4: algorithm (u16), uncompressed_length (u24),
// compressed_certificate_message<1..2^24-1> (u24-prefixed).
/**
 * CertificateStatus (RFC 6066 §8): status_type ocsp(1), then the DER OCSP
 * response as an opaque<1..2^24-1>. The body of the TLS 1.2 handshake
 * message, and of the status_request extension in a TLS 1.3 CertificateEntry.
 */
function build_certificate_status(response) {
  let r = toU8(response);
  let out = new Uint8Array(4 + r.length);
  out[0] = 1;
  out[1] = (r.length >>> 16) & 0xff; out[2] = (r.length >>> 8) & 0xff; out[3] = r.length & 0xff;
  out.set(r, 4);
  return out;
}

/** CertificateStatus → { status_type, response }; decode_error on a bad length. */
function parse_certificate_status(body) {
  if (body.length < 4) throw parseError('CertificateStatus: too short');
  let len = (body[1] << 16) | (body[2] << 8) | body[3];
  if (len === 0 || 4 + len !== body.length) throw parseError('CertificateStatus: bad length');
  return { status_type: body[0], response: body.slice(4) };
}

function build_compressed_certificate(params) {
  let data = params.compressed;
  let out = new Uint8Array(2 + 3 + 3 + data.length);
  let o = 0;
  o = w_u16(out, o, params.algorithm);
  out[o++] = (params.uncompressed_length >>> 16) & 0xff; out[o++] = (params.uncompressed_length >>> 8) & 0xff; out[o++] = params.uncompressed_length & 0xff;
  out[o++] = (data.length >>> 16) & 0xff; out[o++] = (data.length >>> 8) & 0xff; out[o++] = data.length & 0xff;
  out.set(data, o);
  return out;
}

function parse_compressed_certificate(body) {
  if (body.length < 8) throw parseError('CompressedCertificate: truncated');
  let algorithm = (body[0] << 8) | body[1];
  let uncompressed_length = (body[2] << 16) | (body[3] << 8) | body[4];
  let n = (body[5] << 16) | (body[6] << 8) | body[7];
  if (n < 1 || 8 + n !== body.length) throw parseError('CompressedCertificate: bad length');
  return { algorithm: algorithm, uncompressed_length: uncompressed_length, compressed: body.subarray(8) };
}

/**
 * A Certificate message's body, as the version negotiated has it:
 *   TLS 1.3 (RFC 8446 §4.4.2): certificate_request_context<0..2^8-1>, then
 *     certificate_list<0..2^24-1> of { cert_data<1..2^24-1>,
 *     extensions<0..2^16-1> };
 *   TLS 1.2 (RFC 5246 §7.4.2): certificate_list<0..2^24-1> of
 *     ASN.1Cert<1..2^24-1>.
 * Every length exact — the list ends the message, each entry inside the
 * list — or decode_error.
 *
 * The version was guessed from the bytes: a body that read as 1.3 was
 * taken as 1.3, and anything else as 1.2 with its list length unchecked
 * ("graceful recovery") — a TLS 1.2 Certificate whose length was wrong was
 * taken (tlsfuzzer). The session always knows which it negotiated.
 *
 * Returns { version, request_context? (1.3), entries: [{ cert,
 * extensions? (1.3) }] }.
 */
function parse_certificate(body, tls13) {
  let off = 0, request_context;
  if (tls13) {
    let rcLen; [rcLen, off] = r_u8(body, off);
    [request_context, off] = r_bytes(body, off, rcLen);
  }
  let listLen; [listLen, off] = r_u24(body, off);
  if (off + listLen !== body.length) {
    throw parseError('Certificate: certificate_list of ' + listLen + ' bytes in ' + (body.length - off));
  }
  const entries = [];
  while (off < body.length) {
    let certLen; [certLen, off] = r_u24(body, off);
    if (certLen === 0) throw parseError('Certificate: an empty certificate in the list');
    let cert; [cert, off] = r_bytes(body, off, certLen);
    if (!tls13) { entries.push({ cert }); continue; }
    let extLen; [extLen, off] = r_u16(body, off);
    let extRaw; [extRaw, off] = r_bytes(body, off, extLen);
    // extRaw is the list body (prefix already consumed above), so use
    // the list parser — parse_extensions() would misread the first two
    // bytes of the first extension as a vector length.
    entries.push({ cert, extensions: parse_extension_list(extRaw) });
  }
  return tls13 ? { version: TLS_VERSION.TLS1_3, request_context, entries }
               : { version: TLS_VERSION.TLS1_2, entries };
}


// CertificateVerify (TLS 1.2/1.3 share the same wire framing at this level)
// struct {
//   SignatureScheme algorithm; // u16
//   opaque signature<0..2^16-1>;
// } CertificateVerify;
function build_certificate_verify(scheme, signature) {
  let sig = toU8(signature || new Uint8Array(0));
  let alg = scheme >>> 0;

  const out = new Uint8Array(2 + 2 + sig.length);
  let off = 0;

  off = w_u16(out, off, alg);
  off = w_u16(out, off, sig.length);
  off = w_bytes(out, off, sig);

  return out;
}

function parse_certificate_verify(body) {
  let off = 0;

  let alg;
  [alg, off] = r_u16(body, off);

  let slen;
  [slen, off] = r_u16(body, off);

  let sig;
  [sig, off] = r_bytes(body, off, slen);

  // The signature vector ends the message; anything after it is framing junk.
  if (off !== body.length) throw parseError('trailing data after CertificateVerify signature');
  // An empty signature is well formed (signature<0..2^16-1>, RFC 8446
  // §4.4.3; RFC 5246 §4.7) and does not verify: decrypt_error, from the
  // check — not decode_error here (tlsfuzzer).

  return { scheme: alg, signature: sig };
}

/* ============================ TLS 1.3 Post-Handshake ============================ */
// NewSessionTicket (TLS1.3)
// struct {
//   uint32 ticket_lifetime;
//   uint32 ticket_age_add;
//   opaque ticket_nonce<0..2^8-1>;
//   opaque ticket<1..2^16-1>;
//   Extension extensions<0..2^16-1>;
// } NewSessionTicket;
function build_new_session_ticket(p) {
  let lifetime = (p && p.ticket_lifetime) >>> 0;
  let age_add  = (p && p.ticket_age_add) >>> 0;
  let nonce    = toU8(p && p.ticket_nonce || new Uint8Array(0));
  let ticket   = toU8(p && p.ticket || new Uint8Array(0));
  let extsBuf  = Array.isArray(p && p.extensions) ? build_extensions(p.extensions) : (p && p.extensions) || veclen(2, new Uint8Array(0));

  const out = new Uint8Array(4 + 4 + 1 + nonce.length + 2 + ticket.length + extsBuf.length);
  let off = 0;

  // u32 big-endian
  off = w_u8(out, off, (lifetime>>>24)&0xFF);
  off = w_u8(out, off, (lifetime>>>16)&0xFF);
  off = w_u8(out, off, (lifetime>>>8)&0xFF);
  off = w_u8(out, off, (lifetime)&0xFF);

  off = w_u8(out, off, (age_add>>>24)&0xFF);
  off = w_u8(out, off, (age_add>>>16)&0xFF);
  off = w_u8(out, off, (age_add>>>8)&0xFF);
  off = w_u8(out, off, (age_add)&0xFF);

  off = w_u8(out, off, nonce.length);
  off = w_bytes(out, off, nonce);

  off = w_u16(out, off, ticket.length);
  off = w_bytes(out, off, ticket);

  off = w_bytes(out, off, extsBuf);

  return out;
}

function parse_new_session_ticket(body) {
  let off = 0;

  // The two u32s were read without a bounds check: a short body read as 0s.
  if (body.length < 8) throw parseError('NewSessionTicket: truncated');
  let lifetime = (body[off]<<24 | body[off+1]<<16 | body[off+2]<<8 | body[off+3]) >>> 0; off+=4;
  let age_add  = (body[off]<<24 | body[off+1]<<16 | body[off+2]<<8 | body[off+3]) >>> 0; off+=4;

  let nlen;
  [nlen, off] = r_u8(body, off);
  let nonce;
  [nonce, off] = r_bytes(body, off, nlen);

  let tlen;
  [tlen, off] = r_u16(body, off);
  let ticket;
  [ticket, off] = r_bytes(body, off, tlen);

  // RFC 8446 §4.6.1 declares ticket<1..2^16-1>: the vector's lower bound is 1,
  // so a zero-length ticket is a grammar violation, not an empty-but-valid
  // value. Enforced here in the codec because it is a property of the wire
  // format; what a session then DOES with a ticket is policy and lives above.
  if (tlen === 0) throw parseError('NewSessionTicket carries an empty ticket');

  // extensions<0..2^16-2> is part of the structure (RFC 8446 §4.6.1): it
  // must be there, and it ends the message (parse_extensions refuses bytes
  // after it). A body that stopped after the ticket passed as "no extensions".
  let extensions = parse_extensions(body.subarray(off));

  return {
    ticket_lifetime: lifetime,
    ticket_age_add: age_add,
    ticket_nonce: nonce,
    ticket: ticket,
    extensions: extensions
  };
}


/* ================================ CertificateRequest ================================ */
// TLS 1.3:
// struct {
//   opaque certificate_request_context<0..2^8-1>;
//   Extension extensions<0..2^16-1>;
// } CertificateRequest;
//
// TLS 1.2:
// struct {
//   ClientCertificateType certificate_types<1..2^8-1>;
//   SignatureAndHashAlgorithm signature_algorithms<2..2^16-2>; // optional in <1.2
//   DistinguishedName certificate_authorities<0..2^16-1>; // vector of DNs, each DN is opaque<1..2^16-1>
// } CertificateRequest;

function build_certificate_request(params) {
  let v = params && params.version || TLS_VERSION.TLS1_3;

  if (is_tls13_wire(v)) {
    // Same dual-spelling accommodation as build_certificate above.
    let ctx = toU8((params && (params.request_context || params.certificate_request_context)) ||
                   new Uint8Array(0));

    // RFC 8446 §4.3.2: "The 'signature_algorithms' extension MUST be specified"
    // in a TLS 1.3 CertificateRequest.
    //
    // Extension assembly belongs here, next to build_hello's, so callers pass
    // SEMANTICS (which algorithms) rather than pre-encoded extension records.
    // Previously only a pre-built `extensions` array was honoured while the
    // session passed `signature_algorithms` as a flat field — silently
    // dropped, producing a CertificateRequest with an empty extensions vector
    // that strict peers reject outright ("missing sigalgs extension").
    let extsBuf;
    if (params && params.extensions && !Array.isArray(params.extensions)) {
      // Pre-encoded extensions vector supplied verbatim.
      extsBuf = params.extensions;
    } else {
      let extList = Array.isArray(params && params.extensions)
        ? params.extensions.slice()
        : [];

      let hasSigAlgs = false;
      for (let i = 0; i < extList.length; i++) {
        let t = extList[i] && extList[i].type;
        if (t === 'SIGNATURE_ALGORITHMS' || t === TLS_EXT.SIGNATURE_ALGORITHMS) { hasSigAlgs = true; break; }
      }

      if (!hasSigAlgs) {
        let sa = (params && params.signature_algorithms) || [];
        if (sa.length === 0) {
          throw new Error('build_certificate_request: TLS 1.3 requires a non-empty signature_algorithms list');
        }
        extList.unshift({ type: 'SIGNATURE_ALGORITHMS', value: sa });
      }

      // certificate_authorities is OPTIONAL and its DistinguishedName list is
      // non-empty by grammar — an empty list means "no constraint", which is
      // expressed by omitting the extension, not by sending an empty one.
      extsBuf = build_extensions(extList);
    }

    let ctxVec = veclen(1, ctx);
    return concatUint8Arrays([ctxVec, extsBuf]);
  }

  // TLS 1.2 / 1.0 / 1.1
  let typesArr = (params && params.certificate_types) || [1]; // rsa_sign(1) as default
  const typesBuf = new Uint8Array(typesArr.length);
  for (let i = 0; i < typesArr.length; i++) typesBuf[i] = typesArr[i] & 0xFF;
  let typesVec = veclen(1, typesBuf);

  let sigalgs = (params && params.signature_algorithms) || [];
  const sigBuf = new Uint8Array(sigalgs.length * 2);
  let o = 0;
  for (let j = 0; j < sigalgs.length; j++) o = w_u16(sigBuf, o, sigalgs[j]);
  let sigVec = sigalgs.length ? veclen(2, sigBuf) : new Uint8Array(0);

  let cas = (params && params.certificate_authorities) || [];
  let caParts = [];
  let caTotal = 0;
  for (let k = 0; k < cas.length; k++) {
    let dn = toU8(cas[k]);
    const ent = new Uint8Array(2 + dn.length);
    let oo = 0; oo = w_u16(ent, oo, dn.length); oo = w_bytes(ent, oo, dn);
    caParts.push(ent); caTotal += ent.length;
  }
  let caVec = veclen(2, caParts.length ? concatUint8Arrays(caParts) : new Uint8Array(0));

  return concatUint8Arrays([typesVec, sigVec, caVec]);
}

function parse_certificate_request(body) {
  // Try TLS 1.3 form first: ctx<1> + extensions<2>
  if (body.length >= 3) {
    let ctxLen = body[0];
    if (1 + ctxLen + 2 <= body.length) {
      let extLen = (body[1 + ctxLen] << 8) | body[2 + ctxLen];
      if (1 + ctxLen + 2 + extLen === body.length) {
        let ctx = body.subarray(1, 1 + ctxLen);
        let extBuf = body.subarray(1 + ctxLen + 2);
        let crExts = parse_extension_list(extBuf);

        // RFC 8446 §4.3.2: "The 'signature_algorithms' extension MUST be
        // specified". Mirrors the same rule already enforced when BUILDING a
        // CertificateRequest — encoder and decoder agree on what the message
        // must contain, so we can neither emit nor accept one without it.
        let hasSigAlgs = false;
        for (let ci = 0; ci < crExts.length; ci++) {
          if (crExts[ci] && crExts[ci].type === TLS_EXT.SIGNATURE_ALGORITHMS) { hasSigAlgs = true; break; }
        }
        if (!hasSigAlgs) {
          throw parseError('TLS 1.3 CertificateRequest without the mandatory signature_algorithms extension');
        }

        return {
          version: TLS_VERSION.TLS1_3,
          request_context: ctx,
          // extBuf skips the 2-byte prefix (validated as extLen above), so it
          // is a bare list — this was reading the prefix twice and breaking
          // every CertificateRequest.
          extensions: crExts
        };
      }
    }
  }

  // Otherwise TLS 1.2/1.1/1.0
  let off = 0;

  let typesBytes, off1;
  [typesBytes, off1] = readVec(body, off, 1);
  off = off1;
  let certificate_types = [];
  for (let i = 0; i < typesBytes.length; i++) certificate_types.push(typesBytes[i] >>> 0);

  let signature_algorithms = [];
  if (off + 2 <= body.length) {
    let sigLen = (body[off] << 8) | body[off + 1];
    if (off + 2 + sigLen <= body.length) {
      off += 2;
      let endSig = off + sigLen;
      while (off < endSig) {
        let alg;
        [alg, off] = r_u16(body, off);
        signature_algorithms.push(alg);
      }
    }
  }

  let cas = [];
  if (off + 2 <= body.length) {
    let caLen;
    [caLen, off] = r_u16(body, off);
    let end = off + caLen;
    while (off < end) {
      let dnLen;
      [dnLen, off] = r_u16(body, off);
      let dn;
      [dn, off] = r_bytes(body, off, dnLen);
      cas.push(dn);
    }
  }

  return {
    version: TLS_VERSION.TLS1_2,
    certificate_types: certificate_types,
    signature_algorithms: signature_algorithms,
    certificate_authorities: cas
  };
}



/* ============================== TLS 1.3 HelloRetryRequest ============================== */
function build_hello_retry_request(params) {
  // params: { cipher_suite, selected_version, selected_group, session_id?, cookie?, other_exts? }
  let rnd = TLS13_HRR_RANDOM;
  let sid = (params && params.session_id) ? toU8(params.session_id) : new Uint8Array(0);
  // The HelloRetryRequest is a ServerHello (RFC 8446 §4.1.4), with the same
  // legacy_version: 0x0303 over TLS, {254,253} over DTLS 1.3 (RFC 9147 §5.3).
  let legacy_version = (params && params.selected_version === DTLS_VERSION.DTLS1_3)
    ? DTLS_VERSION.DTLS1_2 : TLS_VERSION.TLS1_2;

  let extList = [];
  // supported_versions (selected)
  extList.push({ type: 'SUPPORTED_VERSIONS', value: (params && params.selected_version) || TLS_VERSION.TLS1_3 });
  // key_share: HRR format = just NamedGroup (2 bytes), NOT ServerHello format
  if (params && params.selected_group != null) {
    let ks_data = new Uint8Array(2);
    ks_data[0] = (params.selected_group >> 8) & 0xff;
    ks_data[1] = params.selected_group & 0xff;
    extList.push({ type: 0x0033, data: ks_data });
  }
  // cookie if supplied
  if (params && params.cookie) {
    extList.push({ type: 'COOKIE', value: params.cookie });
  }
  // other extensions passthrough
  if (params && Array.isArray(params.other_exts)) {
    for (let i=0;i<params.other_exts.length;i++) extList.push(params.other_exts[i]);
  }

  let extsBuf = build_extensions(extList);
  let cipher_suite = (params && typeof params.cipher_suite==='number') ? params.cipher_suite : 0x1301;

  // Wire = legacy_version + random + sid_len + sid + cipher_suite + compression(0) + extensions
  const out = new Uint8Array(2 + 32 + 1 + sid.length + 2 + 1 + extsBuf.length);
  let off = 0;
  off = w_u16(out, off, legacy_version);
  off = w_bytes(out, off, rnd);
  off = w_u8(out, off, sid.length);
  if (sid.length > 0) off = w_bytes(out, off, sid);
  off = w_u16(out, off, cipher_suite);
  off = w_u8(out, off, 0);
  off = w_bytes(out, off, extsBuf);
  return out;
}

/* ============================== TLS 1.2 ServerKeyExchange ============================== */
// We'll implement the common ECDHE form and basic DHE form.
// ECDHE ServerKeyExchange:
//   struct {
//     ECParameters curve;          // curve_type(1)=3, named_curve(2)
//     opaque ec_point<1..2^8-1>;   // server's ephemeral ECDH public key
//     digitally-signed struct { .. } // in TLS1.2: SignatureAndHashAlgorithm(2) + signature<2>
//   }
function build_server_key_exchange_ecdhe(p) {
  // p: { group:u16, public:Uint8Array|string, sig_alg:u16, signature:Uint8Array|string }
  let pub = toU8(p.public_key||new Uint8Array(0));

  const head = new Uint8Array(1+2 + 1 + pub.length);
  let off = 0;
  off = w_u8(head, off, 3);                // curve_type = named_curve
  off = w_u16(head, off, p.group>>>0);     // named group
  off = w_u8(head, off, pub.length);       // ec_point length
  off = w_bytes(head, off, pub);

  let sig = toU8(p.signature||new Uint8Array(0));
  const sigpart = new Uint8Array(2 + 2 + sig.length);
  let o2 = 0;
  o2 = w_u16(sigpart, o2, p.sig_alg>>>0);
  o2 = w_u16(sigpart, o2, sig.length);
  o2 = w_bytes(sigpart, o2, sig);

  return concatUint8Arrays([head, sigpart]);
}

function parse_server_key_exchange(body) {
  let off = 0;
  let curve_type;
  [curve_type, off] = r_u8(body, off);

  if (curve_type === 3) { // named_curve (ECDHE)
    let group;
    [group, off] = r_u16(body, off);

    let plen;
    [plen, off] = r_u8(body, off);

    let pub;
    [pub, off] = r_bytes(body, off, plen);

    let sig_alg;
    [sig_alg, off] = r_u16(body, off);

    let slen;
    [slen, off] = r_u16(body, off);

    let sig;
    [sig, off] = r_bytes(body, off, slen);

    return { kex: 'ECDHE', group: group, public_key: pub, sig_alg: sig_alg, signature: sig };
  }

  // Not a named curve (RFC 8422 §5.4: the only ECCurveType a TLS 1.2 ECDHE
  // ServerKeyExchange may carry). DHE parameters were read here once — from
  // the wrong offset — for suites this library no longer has.
  throw parseError('ServerKeyExchange: ECCurveType ' + curve_type + ', not named_curve', TLS_ALERT.ILLEGAL_PARAMETER);
}

/* ============================== TLS 1.2 ClientKeyExchange ============================== */
// Two common forms:
// 1) ECDHE: opaque ec_point<1..2^8-1>
// 2) RSA  : EncryptedPreMasterSecret opaque<2>
function build_client_key_exchange_ecdhe(pubkey) {
  let p = toU8(pubkey||new Uint8Array(0));
  return veclen(1, p);
}
function parse_client_key_exchange_ecdhe(body) {
  let off=0; let v; [v,off]=readVec(body,0,1); return v;
}

function build_client_key_exchange_rsa(enc_pms) {
  let e = toU8(enc_pms||new Uint8Array(0));
  return veclen(2, e);
}
function parse_client_key_exchange_rsa(body) {
  let off=0; let v; [v,off]=readVec(body,0,2); return v;
}

/* ============================== TLS 1.2 NewSessionTicket ============================== */
// struct {
//   uint32 ticket_lifetime_hint;
//   opaque ticket<0..2^16-1>;
// } NewSessionTicket;
function build_new_session_ticket_tls12(p) {
  let hint = (p && p.ticket_lifetime_hint) >>> 0;
  let ticket = toU8(p && p.ticket || new Uint8Array(0));
  const out = new Uint8Array(4 + 2 + ticket.length);
  let off = 0;
  off = w_u8(out, off, (hint>>>24)&0xFF);
  off = w_u8(out, off, (hint>>>16)&0xFF);
  off = w_u8(out, off, (hint>>>8)&0xFF);
  off = w_u8(out, off, (hint)&0xFF);
  off = w_u16(out, off, ticket.length);
  off = w_bytes(out, off, ticket);
  return out;
}
// RFC 5077 §3.3: ticket_lifetime_hint, ticket<0..2^16-1>, nothing after.
function parse_new_session_ticket_tls12(body) {
  let off=0;
  if (body.length < 4) throw parseError('NewSessionTicket: truncated');
  let hint = (body[off]<<24 | body[off+1]<<16 | body[off+2]<<8 | body[off+3])>>>0; off+=4;
  let tlen; [tlen,off]=r_u16(body,off); let t; [t,off]=r_bytes(body,off,tlen);
  if (off !== body.length) throw parseError('NewSessionTicket: ' + (body.length - off) + ' trailing bytes');
  return { ticket_lifetime_hint: hint, ticket: t };
}

/* ============================= Handshake message ============================= */


function build_message(type,body) {

  const out = new Uint8Array(4 + body.length);
  let off = 0;

  off = w_u8(out, off, type);
  off = w_u24(out, off, body.length);
  off = w_bytes(out, off, body);

  return out;
}

function parse_message(buf) {
  let off = 0;
  let t;
  [t, off] = r_u8(buf, off);

  let l;
  [l, off] = r_u24(buf, off);

  let b;
  [b, off] = r_bytes(buf, off, l);

  return { type: t, body: b };
}


// Build ServerECDHParams structure for ECDHE in TLS 1.2
// group: u16 (e.g. 0x001D or 0x0017)
// public_key: Uint8Array (already normalized for wire format)
function build_server_ecdh_params(group, public_key) {
  const params = new Uint8Array(1 + 2 + 1 + public_key.length);
  let off = 0;
  off = w_u8(params, off, 3);                 // curve_type = named_curve
  off = w_u16(params, off, group >>> 0);      // namedcurve
  off = w_u8(params, off, public_key.length); // pubkey length
  off = w_bytes(params, off, public_key);     // pubkey
  return params;
}


/* ========================= KeyUpdate (RFC 8446 §4.6.3) ========================= */

/**
 * Build KeyUpdate message body.
 * request_update: 0 = update_not_requested, 1 = update_requested
 */
function build_key_update(request_update) {
  return new Uint8Array([request_update ? 1 : 0]);
}

/**
 * Parse KeyUpdate message body (RFC 8446 §4.6.3): one byte, 0 or 1.
 * Returns { request_update: 0|1 }. Another length: decode_error; another
 * value: illegal_parameter ("MUST" — it was read as 0, and a 2 passed).
 */
function parse_key_update(body) {
  if (!body || body.length !== 1) throw parseError('KeyUpdate of ' + (body ? body.length : 0) + ' bytes, not 1');
  if (body[0] > 1) throw parseError('KeyUpdate request_update ' + body[0] + ', not 0 or 1', TLS_ALERT.ILLEGAL_PARAMETER);
  return { request_update: body[0] };
}


/* ============================== DTLS Handshake Message ============================== */

/**
 * Build a DTLS handshake message from a TLS message.
 * Adds 8-byte reconstruction header: msg_seq(2) + frag_offset(3) + frag_length(3).
 *
 * tls_msg: Uint8Array — TLS format: type(1) + length(3) + body
 * msg_seq: u16 — handshake message sequence number
 * frag_offset: optional, defaults to 0
 * frag_length: optional, defaults to full body length
 */
function build_dtls_handshake(tls_msg, msg_seq, frag_offset, frag_length) {
  let type = tls_msg[0];
  let total_length = (tls_msg[1] << 16) | (tls_msg[2] << 8) | tls_msg[3];
  let body = tls_msg.subarray(4);

  if (frag_offset === undefined) frag_offset = 0;
  if (frag_length === undefined) frag_length = body.length;

  return build_dtls_fragment(type, total_length, msg_seq, frag_offset, body.subarray(frag_offset, frag_offset + frag_length));
}

/**
 * One fragment of a DTLS handshake message (RFC 6347 §4.2.2, RFC 9147
 * §5.2): its 12-byte header — type, the whole message's length, message_seq,
 * the fragment's offset and length — and its bytes.
 */
function build_dtls_fragment(type, total_length, msg_seq, frag_offset, frag_body) {
  let out = new Uint8Array(12 + frag_body.length);
  let off = 0;
  off = w_u8(out, off, type);
  off = w_u24(out, off, total_length);
  off = w_u16(out, off, msg_seq);
  off = w_u24(out, off, frag_offset);
  off = w_u24(out, off, frag_body.length);
  off = w_bytes(out, off, frag_body);
  return out;
}

/**
 * Parse a DTLS handshake message.
 * Returns { type, length, msg_seq, frag_offset, frag_length, body }.
 */
function parse_dtls_handshake(buf) {
  let off = 0;
  let type;       [type, off]       = r_u8(buf, off);
  let length;     [length, off]     = r_u24(buf, off);
  let msg_seq;    [msg_seq, off]    = r_u16(buf, off);
  let frag_offset;[frag_offset, off]= r_u24(buf, off);
  let frag_length;[frag_length, off]= r_u24(buf, off);
  let body;       [body, off]       = r_bytes(buf, off, frag_length);
  return { type, length, msg_seq, frag_offset, frag_length, body };
}


/* ============================== DTLS 1.2 HelloVerifyRequest ============================== */

/**
 * Build HelloVerifyRequest body (DTLS 1.2 — message type 3).
 * params: { server_version?, cookie: Uint8Array }
 */
function build_hello_verify_request(params) {
  let version = (params && params.server_version) || DTLS_VERSION.DTLS1_2;
  let cookie = toU8(params && params.cookie || new Uint8Array(0));
  let out = new Uint8Array(2 + 1 + cookie.length);
  let off = 0;
  off = w_u16(out, off, version);
  off = w_u8(out, off, cookie.length);
  if (cookie.length > 0) off = w_bytes(out, off, cookie);
  return out;
}

/**
 * Parse HelloVerifyRequest body.
 * Returns { server_version, cookie }.
 */
// RFC 6347 §4.2.1: server_version, then cookie<0..2^8-1> — and nothing
// after it (decode_error). Trailing bytes were ignored.
function parse_hello_verify_request(body) {
  let off = 0;
  let server_version; [server_version, off] = r_u16(body, off);
  let cookieLen;      [cookieLen, off] = r_u8(body, off);
  let cookie = new Uint8Array(0);
  if (cookieLen > 0) { [cookie, off] = r_bytes(body, off, cookieLen); }
  if (off !== body.length) throw parseError('HelloVerifyRequest: ' + (body.length - off) + ' trailing bytes');
  return { server_version, cookie };
}


/* ================================ Exports ================================= */

// Warning alerts taken in a row, nothing else between: BoringSSL's limit
// (BoGo TooManyWarningAlerts).
const MAX_WARNING_ALERTS = 4;

// The most plaintext a record carries (RFC 8446 §5.1, RFC 5246 §6.2.1):
// 2^14 — TLS and DTLS, both directions. One constant for every layer that
// cuts or checks records (TLSSession, TLSSocket, DTLSSession).
const MAX_RECORD_PLAINTEXT = 16384;

/**
 * What an alert record from the peer says — one reading for TLS over TCP and
 * DTLS, which each had their own and disagreed (an empty alert, a level that
 * is neither, user_canceled at the fatal level). Two bytes, a level of 1 or
 * 2 (RFC 8446 §6, RFC 5246 §7.2); an empty one is a zero-length fragment
 * (§5.1 forbids them for alerts): unexpected_message; another length,
 * decode_error; another level, illegal_parameter — each as
 * { error: { alert, message } }. Otherwise { level, desc, fatal }:
 * in TLS 1.3 every alert but close_notify and user_canceled is fatal,
 * "regardless of the AlertLevel" (§6.2, §6); before it, the level says.
 */
function read_peer_alert(body, is13) {
  if (!body || body.length === 0) return { error: { alert: TLS_ALERT.UNEXPECTED_MESSAGE, message: 'empty alert record' } };
  if (body.length !== 2) return { error: { alert: TLS_ALERT.DECODE_ERROR, message: 'alert of ' + body.length + ' bytes, not 2' } };
  let level = body[0], desc = body[1];
  if (level !== TLS_ALERT_LEVEL.WARNING && level !== TLS_ALERT_LEVEL.FATAL) {
    return { error: { alert: TLS_ALERT.ILLEGAL_PARAMETER, message: 'alert of level ' + level } };
  }
  let fatal = is13 ? (desc !== TLS_ALERT.CLOSE_NOTIFY && desc !== TLS_ALERT.USER_CANCELED) : level === TLS_ALERT_LEVEL.FATAL;
  return { level: level, desc: desc, fatal: fatal };
}

// An alert's name, lowercase as the RFC writes it ('record_overflow'), or null.
function alert_name(desc) {
  for (const k in TLS_ALERT) if (TLS_ALERT[k] === desc) return k.toLowerCase();
  return null;
}

/**
 * A fatal alert of OURS, as every layer reports it — TLSSession, TLSSocket
 * and DTLSSession alike, which gave a bare Error, one with a code, and one
 * with neither: the message, err.alert (what we sent), err.code —
 * ERR_SSL_<ALERT> (OpenSSL's reason codes as node:tls has them:
 * ERR_SSL_RECORD_OVERFLOW, ERR_SSL_UNEXPECTED_MESSAGE …) unless a more
 * precise one is given (ERR_TLS_CERT_PIN_MISMATCH). An error that already
 * has them keeps its own.
 */
function local_alert_error(desc, message, code) {
  const err = message instanceof Error ? message : new Error(message);
  if (err.alert === undefined) err.alert = desc;
  if (!err.code) err.code = code || ('ERR_SSL_' + (alert_name(desc) || 'alert_' + desc).toUpperCase());
  return err;
}

// A received alert as OpenSSL names it (its reason, SSL_AD_REASON_OFFSET +
// the alert): what node:tls makes the error's code of — ERR_SSL_ and the
// reason upper-cased, spaces to underscores ('ssl/tls alert handshake
// failure' → ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE).
const PEER_ALERT_REASON = {
  10: 'ssl/tls alert unexpected message', 20: 'ssl/tls alert bad record mac',
  21: 'tlsv1 alert decryption failed', 22: 'tlsv1 alert record overflow',
  30: 'ssl/tls alert decompression failure', 40: 'ssl/tls alert handshake failure',
  41: 'ssl/tls alert no certificate', 42: 'ssl/tls alert bad certificate',
  43: 'ssl/tls alert unsupported certificate', 44: 'ssl/tls alert certificate revoked',
  45: 'ssl/tls alert certificate expired', 46: 'ssl/tls alert certificate unknown',
  47: 'ssl/tls alert illegal parameter', 48: 'tlsv1 alert unknown ca', 49: 'tlsv1 alert access denied',
  50: 'tlsv1 alert decode error', 51: 'tlsv1 alert decrypt error', 60: 'tlsv1 alert export restriction',
  70: 'tlsv1 alert protocol version', 71: 'tlsv1 alert insufficient security', 80: 'tlsv1 alert internal error',
  86: 'tlsv1 alert inappropriate fallback', 90: 'tlsv1 alert user cancelled', 100: 'tlsv1 alert no renegotiation',
  109: 'tlsv13 alert missing extension', 110: 'tlsv1 unsupported extension',
  111: 'tlsv1 certificate unobtainable', 112: 'tlsv1 unrecognized name',
  113: 'tlsv1 bad certificate status response', 114: 'tlsv1 bad certificate hash value',
  115: 'tlsv1 alert unknown psk identity', 116: 'tlsv13 alert certificate required',
  120: 'tlsv1 alert no application protocol',
};

/**
 * A fatal alert the peer sent, as the error both transports report it — TLS
 * over TCP and DTLS alike: 'peer sent fatal alert: <name> (<code>)',
 * err.alert the code; err.code node:tls's for it (PEER_ALERT_REASON:
 * ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED, …) and err.reason OpenSSL's
 * text — ERR_TLS_ALERT_RECEIVED for one OpenSSL has no name for (ech_required).
 * The code was ERR_TLS_ALERT_RECEIVED for all of them, so an application
 * could not tell them apart by code as it does under node:tls. DTLS reported
 * 'DTLS alert: level=2 desc=121', no code, no name.
 */
function peer_alert_error(desc) {
  const err = new Error('peer sent fatal alert: ' + (alert_name(desc) || 'alert') + ' (' + desc + ')');
  const reason = PEER_ALERT_REASON[desc];
  err.code = reason ? 'ERR_SSL_' + reason.toUpperCase().replace(/ /g, '_') : 'ERR_TLS_ALERT_RECEIVED';
  if (reason) err.reason = reason;
  err.alert = desc;
  return err;
}

export {
  build_dtls_fragment,
  parseError,
  local_alert_error,
  alert_name,
  peer_alert_error,
  read_peer_alert,
  MAX_WARNING_ALERTS,
  MAX_RECORD_PLAINTEXT,
  HANDSHAKE_MESSAGE_MAX,
  TLS_VERSION,
  DTLS_VERSION,
  is_tls13_wire,
  is_tls12_wire,
  version_name,
  TLS_CONTENT_TYPE,
  TLS_ALERT_LEVEL,
  TLS_ALERT,
  TLS_MESSAGE_TYPE,
  TLS_EXT,

  w_u8,
  w_u16,
  w_u24,
  w_u48,
  w_u64,
  w_bytes,
  r_u8,
  r_u16,
  r_u24,
  r_bytes,
  veclen,
  readVec,

  exts,
  build_extensions,
  parse_extensions,
  parse_extension_list,

  build_message,
  parse_message,
  build_hello,
  parse_hello,

  build_certificate,
  parse_certificate,
  build_compressed_certificate,
  parse_compressed_certificate,
  build_certificate_status,
  parse_certificate_status,

  build_certificate_verify,
  parse_certificate_verify,

  build_new_session_ticket,
  parse_new_session_ticket,

  build_certificate_request,
  parse_certificate_request,

  build_hello_retry_request,
  TLS13_HRR_RANDOM,

  build_server_key_exchange_ecdhe,
  parse_server_key_exchange,

  build_client_key_exchange_ecdhe,
  parse_client_key_exchange_ecdhe,

  build_client_key_exchange_rsa,
  parse_client_key_exchange_rsa,

  build_new_session_ticket_tls12,
  parse_new_session_ticket_tls12,

  build_server_ecdh_params,

  build_key_update,
  parse_key_update,

  // DTLS
  build_dtls_handshake,
  parse_dtls_handshake,
  build_hello_verify_request,
  parse_hello_verify_request,
};