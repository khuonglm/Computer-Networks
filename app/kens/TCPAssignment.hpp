/*
 * E_TCPAssignment.hpp
 *
 *  Created on: 2014. 11. 20.
 *      Author: Keunhong Lee
 */

#ifndef E_TCPASSIGNMENT_HPP_
#define E_TCPASSIGNMENT_HPP_

#include <E/Networking/E_Host.hpp>
#include <E/Networking/E_Networking.hpp>
#include <E/Networking/E_TimerModule.hpp>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

#define MAX_WINDOW_SIZE (UINT16_MAX)
#define BUFFER_SIZE 2 * 1024 * 1024
#define MSS 512
#define ALPHA_RTT 0.125
#define BETA_DEVRTT 0.25

namespace E {

typedef std::pair<int, int> pid_fd;

struct pid_fd_hash {
  template <class T1, class T2>
  std::size_t operator () (const std::pair<T1, T2> &p) const {
      auto h1 = std::hash<T1>{}(p.first);
      auto h2 = std::hash<T2>{}(p.second);
      return h1 ^ (h2 << 1); 
  }
};

enum class TCPState {
  CLOSED,
  LISTEN,
  SYN_SENT,
  SYN_RCVD,
  ESTABLISHED,
  FIN_WAIT_1,
  FIN_WAIT_2,
  CLOSING,
  TIMEWAIT,
  CLOSE_WAIT,
  LAST_ACK
};

struct TimerPayload {
  int pid;
  int fd;
  bool isDataTimeout;
  uint32_t seqNum;
};

struct CircularBuffer {
  std::vector<uint8_t> buffer;
  uint32_t head = 0, tail = 0;
  bool isEmpty = true;
  
  CircularBuffer() {}

  void init(uint32_t sz) {
    buffer.resize(sz);
    head = tail = 0;
    isEmpty = true;
  }

  uint32_t usedSize() {
    if(isEmpty) return 0;
    return head < tail? tail - head: (uint32_t)buffer.size() - head + tail;
  }

  uint32_t freeSize() {
    return (uint32_t)buffer.size() - usedSize();
  }
  
  void pop_front(uint32_t num_elems) {
    num_elems = std::min(num_elems, usedSize());
    head += num_elems;
    uint32_t sz = buffer.size();
    if(head >= sz) head -= sz;
    if(head == tail && num_elems) isEmpty = true;
  }

  // copy sz bytes starting from idx of buffer to dst
  void read(uint8_t* dst, uint32_t sz, uint32_t idx = 0) {
    assert(idx <= usedSize() && sz <= usedSize() - idx && dst);
    uint32_t bufSz = buffer.size();
    uint32_t start = (head + idx) % bufSz;
    uint32_t firstChunk = std::min(sz, bufSz - start);
    memcpy(dst, buffer.data() + start, firstChunk);
    if (firstChunk < sz)
      memcpy(dst + firstChunk, buffer.data(), sz - firstChunk);
  }

  void read(std::vector<uint8_t>& dst, uint32_t sz, uint32_t idx = 0) {
    dst.resize(sz);
    read(dst.data(), sz, idx);
  }

  // copy sz bytes from src to tail of buffer
  void write(uint8_t* src, uint32_t sz) {
    assert(sz <= freeSize() && src);
    if(sz) isEmpty = false;
    uint32_t bufSz = buffer.size();
    uint32_t firstChunk = std::min(sz, bufSz - tail);
    memcpy(buffer.data() + tail, src, firstChunk);
    if (firstChunk < sz)
        memcpy(buffer.data(), src + firstChunk, sz - firstChunk);
    tail = (tail + sz) % bufSz;
  }

  void write(std::vector<uint8_t>& src) {
    write(src.data(), src.size());
  }
};

struct RWCall {
  bool isBlocked = false;
  UUID blockedUUID = 0;
  void* appBuffer = NULL;
  uint32_t sz = 0;

  RWCall() {}
};

struct UnAckedPacket {
  bool isRetransmitted;
  uint32_t seqNum;             // starting seq num of this packet
  uint32_t len;                // payload length
  std::vector<uint8_t> packetData;   // copy of the full TCP packet (for retransmit)
  uint64_t sentTime;           // getCurrentTime() at send time, for RTT sample
  UUID timerId = 0;                // so you can cancelTimer() when ACKed
  uint32_t retransmissionCount = 0;
};

struct Socket {
  // identity
  int pid;
  int fd;

  // bound local address in network order
  uint32_t localIp = 0;
  uint16_t localPort = 0;

  // remote address in network order
  uint32_t remoteIp = 0;
  uint16_t remotePort = 0;

  TCPState tcpState = TCPState::CLOSED;

  // sender side
  RWCall writeCall;
  CircularBuffer sndBuffer;
  uint32_t seqNum = 0; // sequence number of next byte to send
  uint32_t sndWnd = MAX_WINDOW_SIZE; // set by receiver window (rcvWnd)
  uint32_t sndBase = 0; // oldest unACKed byte
  // [sndBase, sndBase + sndWnd]

  // retransmission
  // unACKed Packets keyed by seqNum
  std::unordered_map<uint32_t, UnAckedPacket> unAckedPackets;
  double estimatedRTT = 100.0;  // ms
  double devRTT = 25.0;

  // receiver side
  RWCall readCall;
  CircularBuffer rcvBuffer;
  uint32_t ackNum = 0; // next byte expect from remote
  uint32_t rcvWnd = MAX_WINDOW_SIZE;

  // For blocking syscalls: save the UUID to reply later
  UUID blockedUUID = 0;
  bool isBlocked = false;
  bool closeBlocked = false;

  UUID timer = 0;

  /* There are 2 types of sockets:
    one with socket() -> bind() -> listen() -> accept()
    one for transferring data connect(), read(), write(), etc
  */

  // listen sockets
  int backlog = -1;

  // For accept(): if accept() arrived before connection completed
  bool acceptWaiting = false;
  // storage for accept()'s addr parameter
  struct sockaddr* acceptAddrPtr = nullptr;
  socklen_t* acceptAddrLenPtr = nullptr;

  void initBuffer() {
    sndBuffer.init(BUFFER_SIZE);
    rcvBuffer.init(BUFFER_SIZE);
    rcvWnd = rcvBuffer.freeSize();
  }

  Socket(int pid = 0, int fd = 0)
  : pid{pid}, fd{fd} {}
};


class TCPAssignment : public HostModule,
                      private RoutingInfoInterface,
                      public SystemCallInterface,
                      public TimerModule {
private:
  // identify each socket by (pid, fd)
  std::unordered_map<pid_fd, Socket, pid_fd_hash> socketTable;
  std::unordered_map<pid_fd, std::queue<Socket>, pid_fd_hash> completedSocketsTable; // fully handshaked, waiting for accept()
  std::unordered_map<pid_fd, std::vector<Socket>, pid_fd_hash> halfOpenSocketsTable; // SYNC received, SYNC-ACK sent, wait for final ACK
  bool portConflict(uint32_t ip, uint16_t port);
  Socket* findSocket(uint32_t localIp, uint16_t localPort, uint32_t remoteIp, uint16_t remotePort);
  virtual void timerCallback(std::any payload) final;
  void recordUnackedPacket(Socket& socket, uint32_t seqNum, size_t payloadLen, Packet& packet, size_t totalLen);
  uint64_t computeTimeoutNs(const Socket& socket);
  void updateRTT(Socket& socket, UnAckedPacket& packet);
  void retransmission(Socket& socket, UnAckedPacket& unacked, uint32_t seqNum);
  void trySendData(Socket& socket);
  void tryReadData(Socket& socket);
  void cancelSocketTimer(Socket& socket);

public:
  TCPAssignment(Host &host);
  virtual void initialize();
  virtual void finalize();
  virtual void syscall_socket(UUID syscallUUID, int pid, int domain, int type);
  virtual void syscall_close(UUID syscallUUID, int pid, int socket_fd);
  virtual void syscall_bind(UUID syscallUUID, int pid, int socket_fd, struct sockaddr* socket_addr, socklen_t addr_len);
  virtual void syscall_listen(UUID syscallUUID, int pid, int socket_fd, int backlog);
  virtual void syscall_connect(UUID syscallUUID, int pid, int socket_fd, struct sockaddr* socket_addr, socklen_t addr_len);
  virtual void syscall_accept(UUID syscallUUID, int pid, int socket_fd, struct sockaddr* socket_addr, socklen_t* addr_len);
  virtual void syscall_getsockname(UUID syscallUUID, int pid, int socket_fd, struct sockaddr* socket_addr, socklen_t* addr_len);
  virtual void syscall_getpeername(UUID syscallUUID, int pid, int socket_fd, struct sockaddr* socket_addr, socklen_t* addr_len);
  virtual void syscall_read(UUID syscallUUID, int pid, int socket_fd,void *buffer, size_t count); 
  virtual void syscall_write(UUID syscallUUID, int pid, int socket_fd, void *buffer, size_t count);
  virtual ~TCPAssignment();

protected:
  virtual void systemCallback(UUID syscallUUID, int pid,
                              const SystemCallParameter &param) final;
  virtual void packetArrived(std::string fromModule, Packet &&packet) final;
  virtual void sendTCPPacket(Socket& socket, bool FIN, bool SYN, bool ACK, uint8_t* payload = NULL, uint32_t data_size = 0) final;
};

class TCPAssignmentProvider {
private:
  TCPAssignmentProvider() {}
  ~TCPAssignmentProvider() {}

public:
  static void allocate(Host &host) { host.addHostModule<TCPAssignment>(host); }
};

} // namespace E

#endif /* E_TCPASSIGNMENT_HPP_ */
