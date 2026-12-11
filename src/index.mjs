/**
 * wsh — Web Shell client library
 *
 * Browser-native remote command execution over WebTransport/WebSocket
 * with Ed25519 authentication.
 */

// CBOR codec + framing
export { cborEncode, cborDecode, cborDecodePrefix, CborError, CBOR_MAX_DEPTH, CBOR_MAX_CONTAINERS, frameEncode, FrameDecoder, FrameSizeError, DEFAULT_MAX_FRAME_SIZE } from './cbor.mjs';

// Protocol messages
export {
  MSG, MSG_NAMES, CHANNEL_KIND, AUTH_METHOD, PROTOCOL_VERSION,
  hello, serverHello, challenge, authMethods, auth, authOk, authFail,
  open, openOk, openFail, resize, signal, exit, close, sessionData, error, ping, pong,
  attach, resume, rename, idleWarning, shutdown, snapshot,
  presence, controlChanged, metrics,
  mcpDiscover, mcpTools, mcpCall, mcpResult, mcpCancel,
  reverseRegister, reverseList, reversePeers, reverseConnect, reverseAccept, reverseReject,
  relayForward, reverseClose, RELAY_FORWARDABLE, isRelayForwardable, RELAY_GATEWAY_FORWARDABLE, isRelayGatewayForwardable,
  openTcp, openUdp, resolveDns, gatewayOk, gatewayFail, gatewayClose,
  inboundOpen, inboundAccept, inboundReject, dnsResult,
  listenRequest, listenOk, listenFail, listenClose, gatewayData,
  clipboard, recordingExport, commandJournal, metricsRequest,
  suspendSession, restartPty, sessionListRequest, sessionList,
  detach, detachOk, detachFail,
  guestInvite, guestJoin, guestRevoke,
  shareSession, shareRevoke,
  compressBegin, compressAck,
  rateControl, rateWarning,
  sessionLink, sessionUnlink,
  copilotAttach, copilotSuggest, copilotDetach,
  keyExchange, encryptedFrame,
  echoAck, echoState, termSync, termDiff,
  nodeAnnounce, nodeRedirect,
  sessionGrant, sessionRevoke,
  fileOp, fileResult, fileChunk,
  listTargets, targetList,
  authorizedKeyAdd, authorizedKeyResult,
  policyEval, policyResult, policyUpdate,
  terminalConfig,
  msgName, isValidMessage,
} from './messages.mjs';

// Auth + crypto
export {
  isEd25519Supported,
  generateKeyPair, exportPublicKeyRaw, exportPublicKeySSH,
  importPublicKeyRaw, exportPrivateKeyPKCS8, importPrivateKeyPKCS8,
  sign, verify, buildTranscript, signChallenge, verifyChallenge,
  resolveSigner, signChallengeWith, signPeerRecordWith,
  buildPeerRecordTranscript, signPeerRecord, verifyPeerRecord,
  fingerprint, shortFingerprint, generateNonce,
  podId, fingerprintToPodId, podIdToFingerprint,
  parseSSHPublicKey, extractRawFromSSHWire, base64Decode,
} from './auth.mjs';

// Transport
export {
  WshTransport, WebTransportTransport, dispatchSerially, SerialQueue,
  parseCertificateHash, normalizeWebTransportOptions,
} from './transport.mjs';
export { WebSocketTransport, WS_FRAME_TYPE } from './transport-ws.mjs';

// QMux (QUIC-v1 frames over an ordered byte stream, draft-ietf-quic-qmux-02)
// -- the wire multiplexing layer WebSocketTransport speaks. Exposed so an
// alternate server implementation (not just the Rust wsh-server, which
// vendors its own port) can speak the same framing without reimplementing
// it -- see clawser's tools/wsh-server.mjs for exactly this use case.
export { QMuxConnection, DEFAULTS as QMUX_DEFAULTS } from './qmux-connection.mjs';
export {
  ERROR_CODE as QMUX_ERROR_CODE, STREAM_INITIATOR as QMUX_STREAM_INITIATOR,
  firstBidiStreamId, nextBidiStreamId, isClientInitiated, isBidirectional,
} from './qmux.mjs';

// Session + Client
export { WshSession } from './session.mjs';
export { WshVirtualSessionBackend, normalizeSessionData } from './virtual-session.mjs';
export { WshClient, MCP_CALL_ID_FEATURE, MCP_CANCEL_FEATURE, STREAM_ANNOUNCE_FEATURE, EXEC_PIPES_FEATURE, TARGETS_FEATURE, RELAY_GATEWAY_FEATURE, SHUTDOWN_REASON_FEATURE } from './client.mjs';
// Gateway forwarding (unix sockets, named endpoints, flow control) -- wsh #120, #123
export { GatewayError } from './gateway-client.mjs';
export { GATEWAY_FAIL, GATEWAY_FAIL_TABLE, GATEWAY_FAIL_LOCAL, gatewayFailName } from './gateway-errors.mjs';
export { GATEWAY_CREDIT_FEATURE, GATEWAY_CREDIT_WINDOW, GATEWAY_LOSSLESS_FEATURE, GATEWAY_LOSSLESS_ACK_FEATURE, GATEWAY_LISTEN_END_FEATURE, GATEWAY_RELEASED } from './gateway-channel.mjs';
export { GATEWAY_DATAGRAM_FEATURE } from './gateway-datagram.mjs';

// End-to-end key exchange (responder side, feature names, signed transcript) -- wsh #90
export { E2E_FEATURE, E2E_SIGN_FEATURE, keyExchangeTranscript, verifyKeyExchangeSignature } from './e2e-exchange.mjs';

// The operator proves its identity to the peer; sealed bridges -- wsh #117
export {
  OPERATOR_PROOF_FEATURE, E2E_SEALED_FEATURE, createReverseChallenge, verifyReverseChallenge, createOperatorProof, verifyOperatorProof,
  challengeTranscript, proofTranscript, GATEWAY_LOSSLESS_SIGNED_FEATURE,
} from './operator-proof.mjs';
export { SealedBridge, BRIDGE_CHANNEL_ID } from './bridge-seal.mjs';

// Channel binding for the login signature -- wsh #119
export { computeChannelBinding, CHANNEL_BINDING_KINDS } from './channel-binding.mjs';

// Key storage
export { WshKeyStore } from './keystore.mjs';

// Host identity (TOFU) -- wsh #59
export { WshKnownHosts } from './known-hosts.mjs';
export { HostKeyError } from './host-key.mjs';

// Typed refusals: a refused login, a failed connection
export { WshAuthError, WshConnectionError, WSH_ERROR_CODES, classifyAuthRefusal } from './errors.mjs';

// File transfer
export { WshFileTransfer } from './file-transfer.mjs';

// Session recording
export { SessionRecorder, SessionPlayer } from './recording.mjs';

// MCP bridge
export { WshMcpBridge } from './mcp-bridge.mjs';

// Typed (object-mode) RPC channels -- wsh #85
export {
  RpcChannel, RpcError, CborSequenceDecoder, RPC_ERROR, RPC_FEATURE, RPC_PROTOCOL_PREFIX, RPC_MAX_MESSAGE_PREFIX,
  RPC_DEFAULT_MAX_MESSAGE, RPC_PROTOCOL_NAME_RE, rpcProtocolFeature, parseRpcFeatures,
  RPC_VIRTUAL_FEATURE, rpcVirtualOffered,
} from './rpc.mjs';
export { RPC_CREDIT_WINDOW } from './rpc-virtual.mjs';
export { RpcMcpTransport, mcpClientTransport, mcpServerTransport } from './rpc-mcp.mjs';
