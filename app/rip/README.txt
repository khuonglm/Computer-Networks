## Initialization

- Discover all interfaces by iterating over nic physical port, and 
initiate the value to 0.

- Broadcast the request to all adjacent neighbors with 
destination IP 255.255.255.255, afi=0, ip=0, metric=16. This is only
sent once in initialization.

- Add a timer to rebroadcast distance vector after timer goes off.

## Send RIP Response

- command = 2, afi = 2, iterate dv_table and write one RIP entry
per known destination.

## Packet arrive:

- If commmand = 1, it means request arrives, send back response by
call sendRIPResponse. Retrieve destination IP using incoming NIC port.

- If command = 2, it means response arrives, update its own distance vector table.

In this distance vector design, we simply use Bellman-Ford to update distance
vector.