#include "EchoAssignment.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <arpa/inet.h>

// !IMPORTANT: allowed system calls.
// !DO NOT USE OTHER NETWORK SYSCALLS (send, recv, select, poll, epoll, fork
// etc.)
//  * socket
//  * bind
//  * listen
//  * accept
//  * read
//  * write
//  * close
//  * getsockname
//  * getpeername
// See below for their usage.
// https://github.com/ANLAB-KAIST/KENSv3/wiki/Misc:-External-Resources#linux-manuals

int EchoAssignment::serverMain(const char *bind_ip, int port,
                               const char *server_hello) {
  // Your server code
  // !IMPORTANT: do not use global variables and do not define/use functions
  // !IMPORTANT: for all system calls, when an error happens, your program must
  // return. e.g., if an read() call return -1, return -1 for serverMain.

  const size_t BUFFER_SIZE = 1024;

  // Create socket
  // this is listening socket waiting for connections
  int server_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if(server_fd == -1)
    return -1;

  // Bind socket
  struct sockaddr_in server_addr;
  memset(&server_addr, 0, sizeof(server_addr));
  server_addr.sin_family = AF_INET; // ipv4 family
  server_addr.sin_addr.s_addr = inet_addr(bind_ip);
  // as network use big endian
  // htons converts machine's format to network's format
  server_addr.sin_port = htons(port);

  if(bind(server_fd, (struct sockaddr*) &server_addr, sizeof(server_addr)) == -1)
    return -1;
  
  struct sockaddr_in local_addr;
  socklen_t addr_len = sizeof(local_addr);
  
  // Listen, ready to connect
  if(listen(server_fd, SOMAXCONN))
    return -1;
  
  // Accept connection, blocking
  struct sockaddr_in client_addr;
  socklen_t client_addr_len = sizeof(client_addr);

  char read_buffer[BUFFER_SIZE], write_buffer[BUFFER_SIZE];
  int read_bytes, write_bytes;
  while(1) {
    int client_fd = accept(server_fd, (struct sockaddr*)&client_addr, &client_addr_len);
    if(client_fd == -1)
      return -1;
    
    /* after it is connected, we could get solid ip instead of 0.0.0.0 */
    if(getsockname(client_fd, (struct sockaddr *)&local_addr, &addr_len) == -1)
        return -1;
    char *server_ip_tmp = inet_ntoa(local_addr.sin_addr);
    char *server_ip = (char *)malloc(strlen(server_ip_tmp));
    strcpy(server_ip, server_ip_tmp);
    
    /* very important to make a copy instead of use returned addr */
    char *client_ip_tmp = inet_ntoa(client_addr.sin_addr);
    char *client_ip = (char *)malloc(strlen(client_ip_tmp));
    strcpy(client_ip, client_ip_tmp);

    memset(&read_buffer, 0, sizeof(read_buffer));
    
    read_bytes = read(client_fd, read_buffer, BUFFER_SIZE - 1);
    if(read_bytes == -1)
      return -1;
    else if(read_bytes == 0)
      break;
    
    if(!strcmp(read_buffer, "hello")) {
      strcpy(write_buffer, server_hello);
    } else if(!strcmp(read_buffer, "whoami")) {
      strcpy(write_buffer, client_ip);
    } else if(!strcmp(read_buffer, "whoru")) {
      strcpy(write_buffer, server_ip);
    } else {
      strcpy(write_buffer, read_buffer);
    }
    write_bytes = strlen(write_buffer);
    write_buffer[write_bytes] = '\n';
    write_buffer[write_bytes + 1] = '\0';
    if(write(client_fd, write_buffer, write_bytes + 1) == -1)
      return -1;
    
    // read_buffer[read_bytes] = '\0';
    submitAnswer(client_ip, read_buffer);
    close(client_fd);
  }

  close(server_fd);

  return 0;
}

int EchoAssignment::clientMain(const char *server_ip, int port,
                               const char *command) {
  // Your client code
  // !IMPORTANT: do not use global variables and do not define/use functions
  // !IMPORTANT: for all system calls, when an error happens, your program must
  // return. e.g., if an read() call return -1, return -1 for clientMain.

  const size_t BUFFER_SIZE = 1024;

  int sock_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if(sock_fd == -1)
    return -1;
  
  struct sockaddr_in server_addr;
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = inet_addr(server_ip);
  server_addr.sin_port = htons(port);

  if(connect(sock_fd, (struct sockaddr*)&server_addr, sizeof(server_addr)) == -1)
    return -1;
  
  char read_buffer[BUFFER_SIZE];

  if(write(sock_fd, command, strlen(command)) == -1)
    return -1;
  
  memset(&read_buffer, 0, sizeof(read_buffer));
  int read_bytes = read(sock_fd, read_buffer, BUFFER_SIZE - 1);
  if(read_bytes == -1)
    return -1;
  
  read_buffer[read_bytes - 1] = '\0';
  submitAnswer(server_ip, read_buffer);

  return 0;
}

static void print_usage(const char *program) {
  printf("Usage: %s <mode> <ip-address> <port-number> <command/server-hello>\n"
         "Modes:\n  c: client\n  s: server\n"
         "Client commands:\n"
         "  hello : server returns <server-hello>\n"
         "  whoami: server returns <client-ip>\n"
         "  whoru : server returns <server-ip>\n"
         "  others: server echos\n"
         "Note: each command is terminated by newline character (\\n)\n"
         "Examples:\n"
         "  server: %s s 0.0.0.0 9000 hello-client\n"
         "  client: %s c 127.0.0.1 9000 whoami\n",
         program, program, program);
}

int EchoAssignment::Main(int argc, char *argv[]) {

  if (argc == 0)
    return 1;

  if (argc != 5) {
    print_usage(argv[0]);
    return 1;
  }

  int port = atoi(argv[3]);
  if (port == 0) {
    printf("Wrong port number\n");
    print_usage(argv[0]);
  }

  switch (*argv[1]) {
  case 'c':
    return clientMain(argv[2], port, argv[4]);
  case 's':
    return serverMain(argv[2], port, argv[4]);
  default:
    print_usage(argv[0]);
    return 1;
  }
}
