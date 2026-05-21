/*
 * E_TCPAssignment.cpp
 *
 *  Created on: 2014. 11. 20.
 *      Author: Keunhong Lee
 */

#include "TCPAssignment.hpp"
#include <E/E_Common.hpp>
#include <E/Networking/E_Host.hpp>
#include <E/Networking/E_NetworkUtil.hpp>
#include <E/Networking/E_Networking.hpp>
#include <E/Networking/E_Packet.hpp>
#include <cerrno>

namespace E {

TCPAssignment::TCPAssignment(Host &host)
    : HostModule("TCP", host), RoutingInfoInterface(host),
      SystemCallInterface(AF_INET, IPPROTO_TCP, host),
      TimerModule("TCP", host) {}

TCPAssignment::~TCPAssignment() {}

void TCPAssignment::initialize() {
  halfOpenSocketsTable.clear();
  completedSocketsTable.clear();
  socketTable.clear();
}

void TCPAssignment::finalize() {
  // clear resources, might need to close(fd)
  for(auto& [key, socket]: socketTable) {
    if(socket.tcpState == TCPState::CLOSED) continue;
    SystemCallInterface::removeFileDescriptor(socket.pid, socket.fd);
  }
  socketTable.clear();
}

void TCPAssignment::syscall_socket(UUID syscallUUID, int pid, int domain, int type) {
  // ignore domain and type as 
  // KENS only domain AF_INET, type SOCK_STREAM, and protocol
  // IPPROTO_TCP
  if(domain != AF_INET || type != SOCK_STREAM) {
    this->returnSystemCall(syscallUUID, -1);
    return;
  }

  int fd = SystemCallInterface::createFileDescriptor(pid);
  if(fd == -1) {
    this->returnSystemCall(syscallUUID, -1);
    return;
  }

  socketTable[{pid, fd}] = Socket(pid, fd);
  this->returnSystemCall(syscallUUID, fd);
}

void TCPAssignment::cancelSocketTimer(Socket& socket) {
  // Cancel any pending timers on half-open children
  auto& halfSockets = halfOpenSocketsTable[{socket.pid, socket.fd}];
  for(auto& halfSock: halfSockets) {
    for(auto& [seq, pkt]: halfSock.unAckedPackets) {
      if(pkt.timerId)
        cancelTimer(pkt.timerId);
    }
  }
  // Cancel any timers on this socket itself
  for (auto& [seq, pkt] : socket.unAckedPackets) {
    if(pkt.timerId)
      cancelTimer(pkt.timerId);
  }
  if(socket.timer)
    cancelTimer(socket.timer);  // if timer is valid
}

void TCPAssignment::syscall_close(UUID syscallUUID, int pid, int socket_fd) {
  if(socketTable.count({pid, socket_fd}) == 0) {
    this->returnSystemCall(syscallUUID, -1);
    return;
  }
  Socket& socket = socketTable[{pid, socket_fd}];
  if (socket.tcpState == TCPState::CLOSED || socket.tcpState == TCPState::LISTEN) {
    cancelSocketTimer(socket);
    SystemCallInterface::removeFileDescriptor(pid, socket_fd);
    socketTable.erase({pid, socket_fd});
    halfOpenSocketsTable.erase({pid, socket_fd});
    completedSocketsTable.erase({pid, socket_fd});
    this->returnSystemCall(syscallUUID, 0);
    return;
  } else if (socket.tcpState == TCPState::CLOSE_WAIT) {
    // passive close
    socket.tcpState = TCPState::LAST_ACK;
    sendTCPPacket(socket, true, false, false);
    ++socket.seqNum;
    socket.closeBlocked = true;
    socket.blockedUUID = syscallUUID;
  } else {
    if (socket.sndBuffer.usedSize() > 0 || socket.sndBase != socket.seqNum) {
      // still data pending, delay FIN
      socket.isBlocked = true;
      socket.blockedUUID = syscallUUID;
      return;
    }

    // active close
    socket.tcpState = TCPState::FIN_WAIT_1;
    sendTCPPacket(socket, true, false, false);
    ++socket.seqNum;
    socket.isBlocked = true;
    socket.blockedUUID = syscallUUID;
  }
}

bool TCPAssignment::portConflict(uint32_t ip, uint16_t port) {
  for(auto& [key, socket]: socketTable) {
    if((socket.localIp == INADDR_ANY || socket.localIp == ip) && socket.localPort == port)
      return true;
  }
  return false;
}

void TCPAssignment::syscall_bind(UUID syscallUUID, int pid, int socket_fd, struct sockaddr* socket_addr, socklen_t addr_len) {
  sockaddr_in *addr_in = (sockaddr_in*)socket_addr;
  uint32_t ip = addr_in->sin_addr.s_addr;
  uint16_t port = addr_in->sin_port;

  // check if no conflict port
  if(portConflict(ip, port)) {
    this->returnSystemCall(syscallUUID, -1);
    return;
  }

  // bind
  Socket& socket = socketTable[{pid, socket_fd}];
  if(socket.localPort != 0) {
    this->returnSystemCall(syscallUUID, -1);
    return;
  }
  socket.localIp = ip;
  socket.localPort = port;
  this->returnSystemCall(syscallUUID, 0);
}

void TCPAssignment::syscall_listen(UUID syscallUUID, int pid, int socket_fd, int backlog) {
  Socket& socket = socketTable[{pid, socket_fd}];
  socket.backlog = backlog;
  socket.tcpState = TCPState::LISTEN;
  this->returnSystemCall(syscallUUID, 0);
}

void TCPAssignment::syscall_connect(UUID syscallUUID, int pid, int socket_fd, struct sockaddr* socket_addr, socklen_t addr_len) {
  sockaddr_in *addr_in = (sockaddr_in*)socket_addr;
  Socket& socket = socketTable[{pid, socket_fd}];
  // bind remote addr
  socket.remoteIp = addr_in->sin_addr.s_addr;
  socket.remotePort = addr_in->sin_port;

  if(socket.localPort == 0) { // if unbound
    // convert to host order
    ipv4_t destIp = NetworkUtil::UINT64ToArray<4UL>(uint64_t(socket.remoteIp));
    // physical port -> wifi/ethernet jack etc -> distinct ip
    uint32_t NICPort = getRoutingTable(destIp);
    std::optional<ipv4_t> ip = getIPAddr(NICPort);
    if(!ip.has_value()) {
      this->returnSystemCall(syscallUUID, -1);
      return;
    }
    // this is network order
    uint32_t hostIp = NetworkUtil::arrayToUINT64(ip.value());
    socket.localIp = hostIp;
    uint16_t hostPort;
    while(true) {
      hostPort = rand() % ((1 << 16) - 1024) + 1024;
      hostPort = htons(hostPort);
      if(portConflict(hostIp, hostPort)) {
        continue;
      } else {
        socket.localPort = hostPort;
        break;
      }
    }
  }

  socket.tcpState = TCPState::SYN_SENT;
  socket.seqNum = rand();
  sendTCPPacket(socket, false, true, false);
  // SYN and FIN consume one byte in seq
  // so that ACK could no SYN, FIN is received
  ++socket.seqNum;

  // wait for accept
  socket.blockedUUID = syscallUUID;
  socket.isBlocked = true;
  // Set a connect timeout timer (~50 seconds)
  TimerPayload tp{socket.pid, socket.fd, false, 0};
  socket.timer = addTimer(std::any(tp), 50000000000LL);
}

void TCPAssignment::syscall_accept(UUID syscallUUID, int pid, int socket_fd, struct sockaddr* socket_addr, socklen_t* addr_len) {
  Socket& listeningSocket = socketTable[{pid, socket_fd}];
  std::queue<Socket>& completedSockets = completedSocketsTable[{pid, socket_fd}];

  if(completedSockets.empty()) {
    // accept() before handshake -> block and wait
    listeningSocket.blockedUUID = syscallUUID;
    listeningSocket.acceptWaiting = true;
    listeningSocket.acceptAddrLenPtr = addr_len;
    listeningSocket.acceptAddrPtr = socket_addr;
    return;
  } else {
    Socket socket = std::move(completedSockets.front());
    completedSockets.pop();

    int fd = SystemCallInterface::createFileDescriptor(pid);
    if(fd == -1) {
      this->returnSystemCall(syscallUUID, -1);
      return;
    }

    socket.pid = pid;
    socket.fd = fd;
    socketTable[{pid, fd}] = socket;

    sockaddr_in* addr_in = (sockaddr_in*)socket_addr;
    addr_in->sin_family = AF_INET;
    addr_in->sin_addr.s_addr = socket.remoteIp;
    addr_in->sin_port = socket.remotePort;
    *addr_len = sizeof(sockaddr_in);

    this->returnSystemCall(syscallUUID, fd);
    return;
  }
}

void TCPAssignment::syscall_getsockname(UUID syscallUUID, int pid, int socket_fd, struct sockaddr* socket_addr, socklen_t* addr_len) {
  Socket& socket = socketTable[{pid, socket_fd}];
  sockaddr_in *addr_in = (sockaddr_in*)socket_addr;
  addr_in->sin_family = AF_INET;
  addr_in->sin_addr.s_addr = socket.localIp;
  addr_in->sin_port = socket.localPort;
  *addr_len = sizeof(sockaddr_in);
  this->returnSystemCall(syscallUUID, 0);
}

void TCPAssignment::syscall_getpeername(UUID syscallUUID, int pid, int socket_fd, struct sockaddr* socket_addr, socklen_t* addr_len) {
  Socket& socket = socketTable[{pid, socket_fd}];
  sockaddr_in* addr_in = (sockaddr_in*)socket_addr;
  addr_in->sin_family = AF_INET;
  addr_in->sin_addr.s_addr = socket.remoteIp;
  addr_in->sin_port = socket.remotePort;
  *addr_len = sizeof(sockaddr_in);
  this->returnSystemCall(syscallUUID, 0);
}

void TCPAssignment::syscall_read(UUID syscallUUID, int pid, int socket_fd,void *buffer, size_t count) {
  Socket& socket = socketTable[{pid, socket_fd}];
  if(socket.rcvBuffer.usedSize() > 0) {
    uint32_t sz = std::min(socket.rcvBuffer.usedSize(), (uint32_t)count);
    socket.rcvBuffer.read((uint8_t*)buffer, sz);
    socket.rcvBuffer.pop_front(sz);
    socket.rcvWnd = socket.rcvBuffer.freeSize();
    this->returnSystemCall(syscallUUID, sz);
    sendTCPPacket(socket, false, false, true);
  } else {
    socket.readCall.isBlocked = true;
    socket.readCall.blockedUUID = syscallUUID;
    socket.readCall.appBuffer = buffer;
    socket.readCall.sz = count;
    return;
  }
}

void TCPAssignment::trySendData(Socket& socket) {
  uint32_t inflights, sndWnd, unsent, send_bytes;
  std::vector<uint8_t> payload;
  payload.reserve(MSS);
  while(true) {
    inflights = socket.seqNum - socket.sndBase;
    if(inflights >= socket.sndWnd) break;
    sndWnd = socket.sndWnd - inflights;
    if(inflights >= socket.sndBuffer.usedSize()) break;
    unsent = socket.sndBuffer.usedSize() - inflights;

    if(inflights >= socket.sndWnd || unsent == 0)
      break;
    
    // each time, send up to MSS
    send_bytes = std::min({(uint32_t)MSS, sndWnd, unsent});
    socket.sndBuffer.read(payload, send_bytes, inflights);
    sendTCPPacket(socket, false, false, false, payload.data(), payload.size());
    socket.seqNum += send_bytes;
  }
}

void TCPAssignment::syscall_write(UUID syscallUUID, int pid, int socket_fd, void *buffer, size_t count) {
  Socket& socket = socketTable[{pid, socket_fd}];
  if(socket.sndBuffer.freeSize() > 0) {
    count = std::min({socket.sndBuffer.freeSize(), (uint32_t)count});
    socket.sndBuffer.write((uint8_t*)buffer, count);
    trySendData(socket);
    this->returnSystemCall(syscallUUID, count);
  } else {
    socket.writeCall.blockedUUID = syscallUUID;
    socket.writeCall.isBlocked = true;
    socket.writeCall.appBuffer = buffer;
    socket.writeCall.sz = count;
    return;
  }
}

void TCPAssignment::systemCallback(UUID syscallUUID, int pid,
                                   const SystemCallParameter &param) {

  switch (param.syscallNumber) {
  case SOCKET:
    this->syscall_socket(syscallUUID, pid, std::get<int>(param.params[0]),
                         std::get<int>(param.params[1]));
    break;
  case CLOSE:
    this->syscall_close(syscallUUID, pid, std::get<int>(param.params[0]));
    break;
  case READ:
    this->syscall_read(syscallUUID, pid, std::get<int>(param.params[0]),
                       std::get<void *>(param.params[1]),
                       std::get<int>(param.params[2]));
    break;
  case WRITE:
    this->syscall_write(syscallUUID, pid, std::get<int>(param.params[0]),
                        std::get<void *>(param.params[1]),
                        std::get<int>(param.params[2]));
    break;
  case CONNECT:
    this->syscall_connect(
        syscallUUID, pid, std::get<int>(param.params[0]),
        static_cast<struct sockaddr *>(std::get<void *>(param.params[1])),
        (socklen_t)std::get<int>(param.params[2]));
    break;
  case LISTEN:
    this->syscall_listen(syscallUUID, pid, std::get<int>(param.params[0]),
                         std::get<int>(param.params[1]));
    break;
  case ACCEPT:
    this->syscall_accept(
        syscallUUID, pid, std::get<int>(param.params[0]),
        static_cast<struct sockaddr *>(std::get<void *>(param.params[1])),
        static_cast<socklen_t *>(std::get<void *>(param.params[2])));
    break;
  case BIND:
    this->syscall_bind(
        syscallUUID, pid, std::get<int>(param.params[0]),
        static_cast<struct sockaddr *>(std::get<void *>(param.params[1])),
        (socklen_t)std::get<int>(param.params[2]));
    break;
  case GETSOCKNAME:
    this->syscall_getsockname(
        syscallUUID, pid, std::get<int>(param.params[0]),
        static_cast<struct sockaddr *>(std::get<void *>(param.params[1])),
        static_cast<socklen_t *>(std::get<void *>(param.params[2])));
    break;
  case GETPEERNAME:
    this->syscall_getpeername(
        syscallUUID, pid, std::get<int>(param.params[0]),
        static_cast<struct sockaddr *>(std::get<void *>(param.params[1])),
        static_cast<socklen_t *>(std::get<void *>(param.params[2])));
    break;
  default:
    assert(0);
  }
}

/*
Packet format:
NOTE: for KENS: we have 14 additional header for ethernet
Offset 0  -> [IP Header, 20 bytes]
  IP header format
    Offset 12, 4 bytes  -> Source IP
    Offset 16, 4 bytes  -> Destination IP
Offset 20 -> [TCP Header, 20 bytes]
  TCP header format
    Offset 20, 2 bytes  -> Source port
    Offset 22, 2 bytes  -> Destination port
    Offset 24, 4 bytes  -> Sequence number
    Offset 28, 4 bytes  -> Acknowledgment number
    Offset 32, 1 byte   -> Data offset (high 4 bits) — usually 0x50 for 20-byte header
    Offset 33, 1 byte   -> Flags: bit0=FIN, bit1=SYN, bit2=RST, bit3=PSH, bit4=ACK
    Offset 34, 2 bytes  -> Window size
    Offset 36, 2 bytes  -> Checksum
    Offset 38, 2 bytes  -> Urgent pointer (set to 0)
Offset 40 -> [Payload, if any]
*/

void TCPAssignment::sendTCPPacket(Socket& socket, bool FIN, bool SYN, bool ACK, uint8_t* payload, uint32_t data_size) {
  size_t packet_size = 54 + data_size;
  Packet packet = Packet(packet_size);

  /* make sure that passed data are in network order */

  /* previously, we save directly in network order
     does not need to reorder for port and ip */
  uint32_t seqNum = htonl(socket.seqNum);
  uint32_t ackNum = htonl(socket.ackNum);
  // how many 32-bit words are needed, 20 bytes -> 5
  // only use high 4 bits, low 4 bits are reserved
  uint8_t dataOffset = 5 << 4;
  uint8_t flags = FIN | (SYN << 1) | (ACK << 4);
  uint16_t windowSize = htons((uint16_t)std::min((uint32_t)socket.rcvWnd, (uint32_t)MAX_WINDOW_SIZE));
  uint16_t urgPtr = 0;
  
  packet.writeData(14 + 12, &socket.localIp, 4);
  packet.writeData(14 + 16, &socket.remoteIp, 4);
  packet.writeData(14 + 20, &socket.localPort, 2);
  packet.writeData(14 + 22, &socket.remotePort, 2);
  packet.writeData(14 + 24, &seqNum, 4);
  packet.writeData(14 + 28, &ackNum, 4);
  packet.writeData(14 + 32, &dataOffset, 1);
  packet.writeData(14 + 33, &flags, 1);
  packet.writeData(14 + 34, &windowSize, 2);
  packet.writeData(14 + 38, &urgPtr, 2);
  if(payload)
    packet.writeData(14 + 40, payload, data_size);

  uint8_t tcpSeg[20 + MSS];
  packet.readData(14 + 20, tcpSeg, 20 + data_size);
  uint16_t checksum = NetworkUtil::tcp_sum(socket.localIp, socket.remoteIp, tcpSeg, 20 + data_size) ^ 0xFFFF;
  checksum = htons(checksum);

  packet.writeData(14 + 36, &checksum, 2);
  HostModule::sendPacket("IPv4", packet);

  if(FIN || SYN || data_size > 0) {
    recordUnackedPacket(socket, socket.seqNum, data_size + SYN + FIN, packet, packet_size);
  }
}

uint64_t TCPAssignment::computeTimeoutNs(const Socket& socket) {
  // estimatedRTT and devRTT are in milliseconds
  double timeoutMs = socket.estimatedRTT + 4.0 * socket.devRTT;
  // Convert to nanoseconds for addTimer
  return (uint64_t)(timeoutMs * 1'000'000.0);
}

void TCPAssignment::recordUnackedPacket(Socket& socket, uint32_t seqNum, size_t payloadLen, Packet& packet, size_t totalLen) {
  // Compute timeout in nanoseconds
  uint64_t timeoutNs = computeTimeoutNs(socket);

  TimerPayload tp{socket.pid, socket.fd, true, seqNum};
  UUID timerId = addTimer(std::any(tp), timeoutNs);

  // Store the unacked record
  UnAckedPacket unacked;
  unacked.seqNum = seqNum;
  unacked.len = payloadLen;
  unacked.packetData.resize(totalLen);
  packet.readData(0, unacked.packetData.data(), totalLen);
  unacked.sentTime = getCurrentTime();   // nanoseconds
  unacked.timerId = timerId;

  socket.unAckedPackets[seqNum] = std::move(unacked);
}

void TCPAssignment::updateRTT(Socket& socket, UnAckedPacket& packet) {
  // Only update RTT for packets that were NOT retransmitted
  // (Karn's algorithm: skip RTT sample if packet was retransmitted)
  if (packet.isRetransmitted) return;

  uint64_t now = getCurrentTime();
  double sampleRTT = (now - packet.sentTime) / 1'000'000.0;  // ns → ms

  socket.estimatedRTT = (1 - ALPHA_RTT) * socket.estimatedRTT + ALPHA_RTT * sampleRTT;
  socket.devRTT = (1 - BETA_DEVRTT)  * socket.devRTT + BETA_DEVRTT  * std::abs(sampleRTT - socket.estimatedRTT);
}

Socket* TCPAssignment::findSocket(uint32_t localIp, uint16_t localPort, uint32_t remoteIp, uint16_t remotePort) {
  Socket* wildcard = nullptr;
  for(auto& [key, sock]: socketTable) {
    // connected socket
    if(sock.localIp == localIp && sock.localPort == localPort
      && sock.remoteIp == remoteIp && sock.remotePort == remotePort) {
      return &sock;
    }
    // listening socket
    if(sock.tcpState == TCPState::LISTEN && sock.localPort == localPort
      && (sock.localIp == localIp || sock.localIp == INADDR_ANY)) {
      wildcard = &sock;
    }
  }
  return wildcard;
}

void TCPAssignment::packetArrived(std::string fromModule, Packet &&packet) {
  uint32_t srcIp, destIp, seqNum, ackNum, dataSz;
  uint16_t destPort, srcPort, wndSize, checksum;
  uint8_t dataOffset, flags;
  packet.readData(14 + 12, &srcIp, 4);
  packet.readData(14 + 16, &destIp, 4);
  packet.readData(14 + 20, &srcPort, 2);
  packet.readData(14 + 22, &destPort, 2);
  packet.readData(14 + 24, &seqNum, 4);
  packet.readData(14 + 28, &ackNum, 4);
  packet.readData(14 + 32, &dataOffset, 1);
  packet.readData(14 + 33, &flags, 1);
  packet.readData(14 + 34, &wndSize, 2);
  packet.readData(14 + 36, &checksum, 2);

  seqNum = ntohl(seqNum);
  ackNum = ntohl(ackNum);
  wndSize = ntohs(wndSize);

  bool FIN = flags & 1;
  bool SYN = (flags >> 1) & 1;
  bool ACK = (flags >> 4) & 1;

  uint16_t ipTotalLen;
  packet.readData(14 + 2, &ipTotalLen, 2);
  ipTotalLen = ntohs(ipTotalLen);
  uint8_t tcpHeaderLen;
  packet.readData(14 + 32, &tcpHeaderLen, 1);
  tcpHeaderLen = (tcpHeaderLen >> 4) * 4;    // upper nibble × 4 (32 bits)
  int payloadLen = ipTotalLen - 20 - tcpHeaderLen;

  size_t tcpLen = ipTotalLen - 20;
  uint8_t tcpSeg[20 + MSS];
  packet.readData(14 + 20, tcpSeg, tcpLen);
  uint16_t result = NetworkUtil::tcp_sum(srcIp, destIp, tcpSeg, tcpLen);
  if (result != 0xFFFF) {
    return;
  }

  //match socket
  Socket* socket = findSocket(destIp, destPort, srcIp, srcPort);
  if(socket == nullptr) {
    return;
  }

  if(socket->tcpState == TCPState::LISTEN && !FIN && SYN && !ACK) {
    std::vector<Socket>& halfOpenSockets = halfOpenSocketsTable[{socket->pid, socket->fd}];
    std::queue<Socket>& completedSockets = completedSocketsTable[{socket->pid, socket->fd}];

    // server receives SYN
    if((int)halfOpenSockets.size() >= socket->backlog) {
      return;
    }
    Socket halfSocket;
    halfSocket.pid = socket->pid;
    halfSocket.fd  = socket->fd;
    halfSocket.tcpState = TCPState::SYN_RCVD;
    halfSocket.localIp = destIp;
    halfSocket.localPort = destPort;
    halfSocket.remoteIp = srcIp;
    halfSocket.remotePort = srcPort;
    halfSocket.ackNum = seqNum + 1;
    halfSocket.seqNum = rand();
    
    sendTCPPacket(halfSocket, false, true, true);
    ++halfSocket.seqNum;
    halfOpenSockets.emplace_back(halfSocket);
  } else if(socket->tcpState == TCPState::SYN_SENT && !FIN && SYN && ACK) {
    // client receives SYN_ACK
    if(socket->seqNum == ackNum) {
      socket->initBuffer();
      socket->ackNum = seqNum + 1;
      socket->sndBase = socket->seqNum;
      socket->sndWnd = wndSize;
      socket->tcpState = TCPState::ESTABLISHED;
      for(auto& [seqNum, packet]: socket->unAckedPackets) {
        cancelTimer(packet.timerId);
      }
      socket->unAckedPackets.clear();
      sendTCPPacket(*socket, false, false, true);
      cancelTimer(socket->timer);
      this->returnSystemCall(socket->blockedUUID, 0);
      socket->isBlocked = false;
    }
  } else if(socket->tcpState == TCPState::LISTEN && !FIN && !SYN && ACK) {
    std::vector<Socket>& halfOpenSockets = halfOpenSocketsTable[{socket->pid, socket->fd}];
    // server receives final ACK when handshaking
    for(auto it = halfOpenSockets.begin(); it != halfOpenSockets.end(); ++it) {
      if(it->tcpState == TCPState::SYN_RCVD && it->remoteIp == srcIp && it->remotePort == srcPort && it->seqNum == ackNum) {
        Socket connSocket = *it;
        *it = std::move(halfOpenSockets.back());
        halfOpenSockets.pop_back();
        for(auto& [seqNum, packet]: connSocket.unAckedPackets) {
          cancelTimer(packet.timerId);
        }
        connSocket.unAckedPackets.clear();
        connSocket.initBuffer();
        connSocket.tcpState = TCPState::ESTABLISHED;
        connSocket.sndBase = connSocket.seqNum;
        connSocket.sndWnd = wndSize;

        if(socket->acceptWaiting) {
          int fd = SystemCallInterface::createFileDescriptor(socket->pid);
          connSocket.pid = socket->pid;
          connSocket.fd = fd;
          socketTable[{socket->pid, fd}] = connSocket;
          
          sockaddr_in* addr_in = (sockaddr_in*)socket->acceptAddrPtr;
          addr_in->sin_family = AF_INET;
          addr_in->sin_addr.s_addr = connSocket.remoteIp;
          addr_in->sin_port = connSocket.remotePort;
          (*socket->acceptAddrLenPtr) = sizeof(sockaddr_in);

          socket->acceptWaiting = false;
          UUID blockedUUID = socket->blockedUUID;

          this->returnSystemCall(blockedUUID, fd);
        } else {
          completedSocketsTable[{socket->pid, socket->fd}].push(std::move(connSocket));
        }
        break;
      }
    }
  } else if(socket->tcpState == TCPState::FIN_WAIT_1 && ACK && !FIN) {
    // FIN_WAIT1 rcv ACK
    socket->tcpState = TCPState::FIN_WAIT_2;
  } else if(socket->tcpState == TCPState::FIN_WAIT_1 && !ACK && FIN) {
    socket->tcpState = TCPState::CLOSING;
    socket->ackNum = seqNum + 1;
    sendTCPPacket(*socket, false, false, true);
  } else if(
    (socket->tcpState == TCPState::FIN_WAIT_2 && FIN)
  || (socket->tcpState == TCPState::FIN_WAIT_1 && FIN && ACK)) {
    // FIN_WAIT2 rcv FIN
    socket->ackNum = seqNum + 1;
    socket->tcpState = TCPState::TIMEWAIT;
    sendTCPPacket(*socket, false, false, true);

    // Set 2MSL timer — when it fires, we complete close()
    // Use 2 * MSL = 2 * 60 seconds = 120,000,000,000 nanoseconds
    TimerPayload tp{socket->pid, socket->fd, false, 0};
    socket->timer = addTimer(std::any(tp), 120000000000LL);
  } else if(socket->tcpState == TCPState::CLOSING && ACK) {
    socket->tcpState = TCPState::TIMEWAIT;
    TimerPayload tp{socket->pid, socket->fd, false, 0};
    socket->timer = addTimer(std::any(tp), 120000000000LL);
  } else if(socket->tcpState == TCPState::LAST_ACK && ACK) {
    UUID blockedClose = socket->blockedUUID;
    SystemCallInterface::removeFileDescriptor(socket->pid, socket->fd);
    socketTable.erase({socket->pid, socket->fd});
    halfOpenSocketsTable.erase({socket->pid, socket->fd});
    completedSocketsTable.erase({socket->pid, socket->fd});
    this->returnSystemCall(blockedClose, 0);
  } else if(socket->tcpState == TCPState::ESTABLISHED) {
    if(ACK) {
      if(ackNum > socket->sndBase && ackNum <= socket->seqNum) {
        socket->sndBuffer.pop_front(ackNum - socket->sndBase);
        socket->sndBase = ackNum;
        socket->sndWnd = wndSize;

        if(socket->writeCall.isBlocked && socket->sndBuffer.freeSize() > 0) {
          uint32_t sz = std::min(socket->writeCall.sz, socket->sndBuffer.freeSize());
          socket->sndBuffer.write((uint8_t*)socket->writeCall.appBuffer, sz);
          // unblocked
          this->returnSystemCall(socket->writeCall.blockedUUID, sz);
          socket->writeCall.isBlocked = false;
        }

        // ACK unacked packets
        std::vector<uint32_t> deletePackets;
        for(auto& [_seqNum, packet]: socket->unAckedPackets) {
          if(_seqNum + packet.len <= ackNum && _seqNum != ackNum) {
            cancelTimer(packet.timerId);
            deletePackets.emplace_back(_seqNum);
            updateRTT(*socket, packet);
          }
        }
        for(auto& _seqNum: deletePackets) {
          socket->unAckedPackets.erase(_seqNum);
        }

        trySendData(*socket);

        if (socket->sndBase == socket->seqNum && socket->sndBuffer.usedSize() == 0 && socket->closeBlocked) {
          socket->tcpState = TCPState::FIN_WAIT_1;
          sendTCPPacket(*socket, true, false, false);
          ++socket->seqNum;
          socket->isBlocked = true;
          socket->closeBlocked = false;
        }
      }
    }
    if(FIN && socket->ackNum == seqNum) {
      socket->ackNum = seqNum + 1;
      socket->tcpState = TCPState::CLOSE_WAIT;
      sendTCPPacket(*socket, false, false, true);

      if (socket->readCall.isBlocked) {
        uint32_t sz = socket->rcvBuffer.usedSize();
        if (sz > 0) {
          sz = std::min(sz, socket->readCall.sz);
          socket->rcvBuffer.read((uint8_t*)socket->readCall.appBuffer, sz);
          socket->rcvBuffer.pop_front(sz);
          socket->rcvWnd = socket->rcvBuffer.freeSize();
          this->returnSystemCall(socket->readCall.blockedUUID, sz);
        } else {
          // Buffer empty + FIN = EOF
          this->returnSystemCall(socket->readCall.blockedUUID, 0);
        }
        socket->readCall.isBlocked = false;
      }
    }
    if(payloadLen > 0) {
      if(seqNum < socket->ackNum || (uint32_t)payloadLen > socket->rcvBuffer.freeSize()) {
        // resend ACK and Re-advertise current window so sender knows to slow down
        sendTCPPacket(*socket, false, false, true);
        return;
      }

      if(seqNum > socket->ackNum) {
        sendTCPPacket(*socket, false, false, true);  // send current ACK to help sender
        return;
      }
      
      std::vector<uint8_t> payload(payloadLen);
      packet.readData(14 + 20 + tcpHeaderLen, payload.data(), payloadLen);
      socket->rcvBuffer.write(payload);
      socket->ackNum += payloadLen;

      if(socket->readCall.isBlocked) {
        uint32_t sz = std::min(socket->readCall.sz, socket->rcvBuffer.usedSize());
        socket->rcvBuffer.read((uint8_t*)socket->readCall.appBuffer, sz);
        socket->rcvBuffer.pop_front(sz);
        socket->rcvWnd = socket->rcvBuffer.freeSize();
        this->returnSystemCall(socket->readCall.blockedUUID, sz);
        socket->readCall.isBlocked = false;
      }

      sendTCPPacket(*socket, false, false, true);
    }
  }
}

void TCPAssignment::retransmission(Socket& socket, UnAckedPacket& unacked, uint32_t seqNum) {
  // Mark as retransmitted so RTT won't be updated from its ACK
  unacked.isRetransmitted = true;
  ++unacked.retransmissionCount;

  // Retransmit: rebuild packet from stored bytes and resend
  size_t pktLen = unacked.packetData.size();
  auto retxPacket = Packet(pktLen);
  retxPacket.writeData(0, unacked.packetData.data(), pktLen);
  sendPacket("IPv4", std::move(retxPacket));

  // Restart the timer
  uint64_t baseNs = computeTimeoutNs(socket);
  uint64_t backoffNs = baseNs * (1ULL << std::min(unacked.retransmissionCount, 6u));
  struct TimerPayload newTp{socket.pid, socket.fd, true, seqNum};
  unacked.timerId = addTimer(std::any(newTp), backoffNs);
  unacked.sentTime = getCurrentTime();
}

void TCPAssignment::timerCallback(std::any payload) {
  TimerPayload tp = std::any_cast<TimerPayload>(payload);

  auto it = socketTable.find({tp.pid, tp.fd});
  if (it == socketTable.end()) return;

  auto& socket = it->second;
  if(!tp.isDataTimeout) {
    if (socket.tcpState == TCPState::TIMEWAIT) {
      UUID blockedClose = socket.blockedUUID;
      socketTable.erase(it);
      halfOpenSocketsTable.erase({tp.pid, tp.fd});
      completedSocketsTable.erase({tp.pid, tp.fd});
      removeFileDescriptor(tp.pid, tp.fd);
      this->returnSystemCall(blockedClose, 0);
    }
    // Also handle connect() timeout:
    else if (socket.tcpState == TCPState::SYN_SENT) {
      UUID blockedConnect = socket.blockedUUID;
      socketTable.erase(it);
      halfOpenSocketsTable.erase({tp.pid, tp.fd});
      completedSocketsTable.erase({tp.pid, tp.fd});
      removeFileDescriptor(tp.pid, tp.fd);
      this->returnSystemCall(blockedConnect, -1);
    }
  } else {
    auto& halfOpenSockets = halfOpenSocketsTable[{tp.pid, tp.fd}];
    bool foundInHalf = false;
    for (auto& halfSocket: halfOpenSockets) {
        auto uit = halfSocket.unAckedPackets.find(tp.seqNum);
        if (uit != halfSocket.unAckedPackets.end()) {
          auto& unacked = uit->second;
          retransmission(halfSocket, unacked, tp.seqNum);
          foundInHalf = true;
          break;
        }
    }
    if (foundInHalf) return;

    auto unackedIt = socket.unAckedPackets.find(tp.seqNum);
    if (unackedIt == socket.unAckedPackets.end()) return;  // already ACKed

    auto& unacked = unackedIt->second;
    retransmission(socket, unacked, tp.seqNum);
  }
}

} // namespace E
