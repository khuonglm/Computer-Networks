/*
 * E_RIPAssignment.cpp
 *
 */

#include <E/E_Common.hpp>
#include <E/Networking/E_Host.hpp>
#include <E/Networking/E_NetworkUtil.hpp>
#include <E/Networking/E_Networking.hpp>
#include <E/Networking/E_Packet.hpp>
#include <cerrno>

#include "RIPAssignment.hpp"

namespace E {

RIPAssignment::RIPAssignment(Host &host)
    : HostModule("UDP", host), RoutingInfoInterface(host),
      TimerModule("UDP", host) {}

RIPAssignment::~RIPAssignment() {}

void RIPAssignment::initialize() {
  dv_table.clear();
  my_interfaces.clear();

  // init 0 to all interfaces
  for(int nic_port = 0; ; ++nic_port) {
    std::optional<ipv4_t> ip_opt = getIPAddr(nic_port);
    if(!ip_opt.has_value()) break;

    uint32_t ip = NetworkUtil::arrayToUINT64(ip_opt.value());
    my_interfaces.emplace_back(ip);
    dv_table[ip] = 0;
  }

  // broadcast to all immediate neighbors
  for(auto& ip: my_interfaces) {
    sendRIPRequest(ip);
  }

  // timer to broadcast
  timerUUID = addTimer((std::any)(int)0, RIPTimerNs);
}

void RIPAssignment::finalize() {
  dv_table.clear();
  my_interfaces.clear();
}

/**
 * @brief Query cost for a host
 *
 * @param ipv4 querying host's IP address
 * @return cost or -1 for no found host
 */
Size RIPAssignment::ripQuery(const ipv4_t &ipv4) {
  uint32_t ip = NetworkUtil::arrayToUINT64(ipv4);
  if(!dv_table.count(ip))
    return -1;
  return dv_table[ip];
}

/*
Packet format:
NOTE: for KENS: we have 14 additional header for ethernet
Offset 0  -> [IP Header, 20 bytes]
  IP header format
    Offset 12, 4 bytes  -> Source IP
    Offset 16, 4 bytes  -> Destination IP
Offset 20 -> [TCP Header, 20 bytes]
  UDP header format
    Offset 20, 2 bytes  -> Source port
    Offset 22, 2 bytes  -> Destination port
    Offset 24, 2 bytes  -> Length
    Offset 26, 2 bytes  -> Checksum
Offset 28 -> [Payload, if any]
*/

void RIPAssignment::sendRIPResponse(uint32_t src_ip, uint32_t dst_ip) {
  uint16_t udp_size = 8 + sizeof(rip_header_t) + sizeof(rip_entry_t) * (uint16_t)dv_table.size();
  uint32_t pkt_size = 14 + 20 + udp_size;
  Packet packet(pkt_size);

  uint16_t src_port = htons(RIPPort);
  uint16_t dst_port = htons(RIPPort);
  udp_size = htons(udp_size);
  uint16_t checksum = 0; // ignore checksum
  packet.writeData(14 + 12, &src_ip, 4);
  packet.writeData(14 + 16, &dst_ip, 4);
  packet.writeData(14 + 20, &src_port, 2);
  packet.writeData(14 + 22, &dst_port, 2);
  packet.writeData(14 + 24, &udp_size, 2);
  packet.writeData(14 + 26, &checksum, 2);

  rip_header_t rip_header;
  rip_header.command = 2;
  rip_header.version = 1;
  rip_header.zero_0 = 0;
  packet.writeData(14 + 28, &rip_header, sizeof(rip_header));

  uint16_t offset = 14 + 28 + sizeof(rip_header);

  for(auto& entry: dv_table) {
    rip_entry_t rip_entry;
    rip_entry.address_family = htons(2);
    rip_entry.zero_1 = 0;
    rip_entry.ip_addr = entry.first;
    rip_entry.zero_2 = 0;
    rip_entry.zero_3 = 0;
    rip_entry.metric = htonl(entry.second);
    packet.writeData(offset, &rip_entry, sizeof(rip_entry));
    offset += sizeof(rip_entry);
  }

  sendPacket("IPv4", std::move(packet));
}

/* for each entry (src_ip), we only send this once at start
  rip entry: one entry only (afi=0, ip=0, metric=16)
*/
void RIPAssignment::sendRIPRequest(uint32_t src_ip) {
  uint16_t udp_size = 8 + sizeof(rip_header_t) + sizeof(rip_entry_t) * 1;
  uint32_t pkt_size = 14 + 20 + udp_size;
  Packet packet(pkt_size);

  uint32_t dst_ip = BroadcastIP;
  uint16_t src_port = htons(RIPPort);
  uint16_t dst_port = htons(RIPPort);
  udp_size = htons(udp_size);
  uint16_t checksum = 0; // ignore checksum
  packet.writeData(14 + 12, &src_ip, 4);
  packet.writeData(14 + 16, &dst_ip, 4);
  packet.writeData(14 + 20, &src_port, 2);
  packet.writeData(14 + 22, &dst_port, 2);
  packet.writeData(14 + 24, &udp_size, 2);
  packet.writeData(14 + 26, &checksum, 2);

  rip_header_t rip_header;
  rip_header.command = 1;
  rip_header.version = 1;
  rip_header.zero_0 = 0;
  packet.writeData(14 + 28, &rip_header, sizeof(rip_header));

  rip_entry_t rip_entry;
  rip_entry.address_family = 0;
  rip_entry.zero_1 = 0;
  rip_entry.ip_addr = 0;
  rip_entry.zero_2 = 0;
  rip_entry.zero_3 = 0;
  rip_entry.metric = 16;
  packet.writeData(14 + 28 + sizeof(rip_header_t), &rip_entry, sizeof(rip_entry));

  sendPacket("IPv4", std::move(packet));
}

bool RIPAssignment::updateDV(std::vector<rip_entry_t>& entries, int in_port) {
  bool changed = false;
  for(auto& rip_entry: entries) {
    rip_entry.metric = ntohl(rip_entry.metric);
    if(rip_entry.metric >= RIPInfinity) continue;
    uint16_t cost = linkCost(in_port);
    if(!dv_table.count(rip_entry.ip_addr)) {
      dv_table[rip_entry.ip_addr] = rip_entry.metric + cost;
      changed = true;
    } else {
      auto& dv_entry = dv_table[rip_entry.ip_addr];
      if(dv_entry > rip_entry.metric + cost) {
        dv_entry = rip_entry.metric + cost;
        changed = true;
      }
    }
  }
  return changed;
}

void RIPAssignment::packetArrived(std::string fromModule, Packet &&packet) {
  uint32_t src_ip, dst_ip;
  uint16_t src_port, dst_port;
  rip_header_t rip_header;
  uint16_t udp_size;

  packet.readData(14 + 12, &src_ip, 4);
  packet.readData(14 + 16, &dst_ip, 4);
  packet.readData(14 + 20, &src_port, 2);
  packet.readData(14 + 22, &dst_port, 2);
  packet.readData(14 + 24, &udp_size, 2);

  src_port = ntohs(src_port);
  dst_port = ntohs(dst_port);
  udp_size = ntohs(udp_size);

  if(src_port != RIPPort || dst_port != RIPPort) {
    return;
  }

  packet.readData(14 + 28, &rip_header, sizeof(rip_header));

  ipv4_t src_ipv4 = NetworkUtil::UINT64ToArray<4UL>((uint64_t)src_ip);
  int port = getRoutingTable(src_ipv4);
  if(rip_header.command == 1) { // receive a request
    dst_ip = NetworkUtil::arrayToUINT64(getIPAddr(port).value());
    sendRIPResponse(dst_ip, src_ip);
  } else { // receive a response
    int num_entries = (udp_size - 8 - sizeof(rip_header_t)) / sizeof(rip_entry_t);
    assert(num_entries >= 0);
    std::vector<rip_entry_t> entries(num_entries);
    size_t offset = 14 + 28 + sizeof(rip_header_t);
    for (size_t i = 0; i < num_entries; ++i) {
      packet.readData(offset, &entries[i], sizeof(rip_entry_t));
      offset += sizeof(rip_entry_t);
    }

    if(updateDV(entries, port)) {
      broadcast();
    }
  }
}

void RIPAssignment::broadcast() {
  for(auto& ip: my_interfaces) {
    sendRIPResponse(ip, BroadcastIP);
  }

  if(timerUUID) {
    cancelTimer(timerUUID);
  }
  // Restart the timer for the next 30-second cycle.
  timerUUID = addTimer((std::any)(int)0, RIPTimerNs);
}

void RIPAssignment::timerCallback(std::any payload) {
  broadcast();
}

} // namespace E
