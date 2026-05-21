PA2 - Context Management and 3-way Handshaking in TCP

## What We Implemented

- socket(): Creates a new socket entry in our socket table and allocates a
  file descriptor using createFileDescriptor(). Initializes the socket in
  CLOSED state.

- bind(): Assigns a local IP and port to a socket. Implements conflict
  detection across all bound sockets, including the case where INADDR_ANY
  (0.0.0.0) overlaps with any specific IP on the same port.

- getsockname(): Reads back the locally bound address from the socket table
  and writes it into the provided sockaddr_in structure.

- getpeername(): similarly to getsockname() but return remote address

- listen(): Transitions the socket to LISTEN state and records the backlog
  limit (only limit half open). Initializes the half-open connection list
  (SYN received, waiting for final ACK) and the completed connection queue
  (ready for accept).

- connect(): Resolves the source IP via the routing table if not already
  bound. Assigns an ephemeral port if needed. Generates a random ISN, sends
  a SYN packet, transitions to SYN_SENT, and blocks by saving the syscall
  UUID. A timeout timer is set to avoid waiting indefinitely.

- accept(): If a completed connection already exists in the queue, immediately
  creates a new fd and returns it. Otherwise blocks by saving the syscall UUID
  and the sockaddr pointer, to be resumed later from packetArrived().

- close(): Sends a FIN packet and transitions to FIN_WAIT_1 (if ESTABLISHED)
  or LAST_ACK (if CLOSE_WAIT). Blocks the syscall until the full FIN exchange
  completes. For sockets in CLOSED or LISTEN state, cleans up immediately.

- read(): if data is available, copy data into buffer immediately and return number of read bytes. Otherwise, blocked until data arrives.

- write(): if there is enough space in send buffer, copy data into send buffer and try to send as much as possible, and return the amount of sent bytes. Otherwise, blocked and wait until the send buffer is available.

## Approach

We maintain a socket table as a std::map keyed by (pid, fd). Each entry is a
struct holding the socket's TCP state, local and remote addresses, sequence
and acknowledgment numbers, backlog and connection queues, and a saved
syscall UUID for any currently blocked call.

The core design principle is that syscalls which depend on network events
(connect, accept, close) never return immediately from systemCallback().
Instead, we save the UUID and resume via returnSystemCall() from inside
packetArrived() once the relevant TCP exchange completes.

packetArrived() drives the TCP state machine by parsing the incoming packet's
IP and TCP headers, demultiplexing to the correct socket using a two-phase
lookup (exact 4-tuple match first, then LISTEN socket fallback), and executing
the appropriate state transition:

- SYN received on LISTEN socket: create half-open entry, send SYN-ACK,
  transition to SYN_RCVD.
- SYN-ACK received on SYN_SENT socket: send final ACK, transition to
  ESTABLISHED, unblock connect().
- Final ACK received completing handshake: move connection from half-open
  to completed queue, unblock accept() if waiting.
- FIN received on ESTABLISHED: send ACK, transition to CLOSE_WAIT.
- FIN received on FIN_WAIT_2: send ACK, transition to TIME_WAIT, set timer.
- ACK received on LAST_ACK: clean up socket, unblock close().
and more ...

Timers are used for the TIME_WAIT period (2MSL) and for connect() timeout,
using addTimer() with a (pid, fd) payload to identify the socket in
timerCallback().

All multi-byte fields in packet headers are handled in network byte order
using htons/htonl when writing and ntohs/ntohl when reading. TCP checksums
are computed using NetworkUtil::tcp_sum() with the IP pseudo-header.

Additionally to project 2, we implemented flow and reliable data transfer. For flow control, we add the window number and inform the sender about the amount of available buffer, so that sender will not overflow. For reliable data transfer, we use accumulate ACK and drop if the arrived packet is not the expected sequence number. On sender side, if ACK does not come, we resend after a period of time by computing RTT and timeout period. When packet arrives on ESTABLISHED state, act accordingly if the packet contains ACK or data payload.