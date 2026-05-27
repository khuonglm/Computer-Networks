/*
 * E_RIPAssignment.hpp
 *
 */

#ifndef E_RIPASSIGNMENT_HPP_
#define E_RIPASSIGNMENT_HPP_

#include <E/Networking/E_Host.hpp>
#include <E/Networking/E_Networking.hpp>
#include <E/Networking/E_TimerModule.hpp>
#include <E/Networking/E_Wire.hpp>

namespace E {

constexpr uint32_t RIPInfinity = 256;
constexpr uint16_t RIPPort = 520;
constexpr uint64_t RIPTimerNs = 5ULL * 1000000000ULL; // 5s timeout in ns
constexpr uint32_t BroadcastIP = 0xFFFFFFFF; // 255.255.255.255 
constexpr Size MaxCost = 20;
constexpr Size calc_cost_lcm(size_t a) {
  return a == 1 ? 1 : std::lcm(a, calc_cost_lcm(a - 1));
}
constexpr Size CostLCM = calc_cost_lcm(MaxCost);

#ifdef HAVE_PRAGMA_PACK
#pragma pack(push, 1)
#elif !defined(HAVE_ATTR_PACK)
#error "Compiler must support packing"
#endif

struct rip_header_t {
  uint8_t command; // 1 - request, 2 - response, 3,4,5 - obsolete/unused
  uint8_t version; // 1 for RIPv1
  uint16_t zero_0; // must be zero
}
#if defined(HAVE_ATTR_PACK)
__attribute__((packed));
#else
;
#endif

struct rip_entry_t {
  uint16_t address_family; // 2 for IP
  uint16_t zero_1;         // must be zero
  uint32_t ip_addr;        // IPv4 address
  uint32_t zero_2;         // must be zero
  uint32_t zero_3;         // must be zero
  uint32_t metric;         // hop-count (max 15) for RIPv1
}
#if defined(HAVE_ATTR_PACK)
__attribute__((packed));
#else
;
#endif


class RIPAssignment : public HostModule,
                      private RoutingInfoInterface,
                      public TimerModule {
private:
  std::unordered_map<uint32_t, uint16_t> dv_table;   // distance vector table: (ip, metric)
  std::vector<uint32_t> my_interfaces; // ip
  UUID timerUUID = 0;
  void sendRIPResponse(uint32_t src_ip, uint32_t dst_ip);
  void sendRIPRequest(uint32_t src_ip);
  bool updateDV(std::vector<rip_entry_t>& entries, int in_port);
  void broadcast();
  virtual void timerCallback(std::any payload) final;

public:
  RIPAssignment(Host &host);

  /**
   * @brief Query cost for a host
   *
   * @param ipv4 querying host's IP address
   * @return cost or -1 for no found host
   */
  Size ripQuery(const ipv4_t &ipv4);

  /**
   * @brief Get cost for local port (link)
   *
   * @param port_num querying port's number
   * @return local link cost
   */
  Size linkCost(int port_num) {
    Size bps = this->getWireSpeed(port_num);
    return CostLCM / bps;
  }

  virtual void initialize();
  virtual void finalize();
  virtual ~RIPAssignment();

protected:
  virtual std::any diagnose(std::any param) final {
    auto ip = std::any_cast<ipv4_t>(param);
    return ripQuery(ip);
  }
  virtual void packetArrived(std::string fromModule, Packet &&packet) final;
};

} // namespace E

#endif /* E_RIPASSIGNMENT_HPP_ */
