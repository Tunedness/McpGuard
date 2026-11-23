// Preloaded into a `mcpguard` process (`node --require`): a TCP connection to the port named by
// SILENT_PORT never completes and never fails, as a connection to a peer whose firewall drops
// the packets does not. Nothing else about `net` changes.
const net = require('node:net');

const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function silentConnect(...args) {
  // `net.connect` hands over its already normalized arguments: `[options, callback]`.
  const target = Array.isArray(args[0]) ? args[0][0] : args[0];
  if (
    target !== null &&
    typeof target === 'object' &&
    Number(target.port) === Number(process.env.SILENT_PORT)
  ) {
    this.connecting = true;
    return this;
  }
  return connect.apply(this, args);
};
