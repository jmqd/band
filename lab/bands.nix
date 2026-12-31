# The bands that the lab and the simulator can start. In the simulator, every
# one of them has to survive random harm, so a band added here is tested without
# any Rust.
#
# `hosts` says how many hosts each region has. `links` says which regions can
# reach each other, and what happens to packets on the way, each way:
# `delayMs`, `jitterMs` around that, and `lossPercent`. A pair of regions
# without a link hears nothing from each other. Hosts in one region always have
# a perfect network.
{
  one-region.hosts.home = 5;

  # The ends only hear of each other from the middle.
  chain = {
    hosts = {
      left = 1;
      middle = 1;
      right = 1;
    };
    links = {
      left.middle = { };
      middle.right = { };
    };
  };

  two-regions = {
    hosts = {
      america = 10;
      asia = 10;
    };
    links.america.asia = {
      delayMs = 75;
      jitterMs = 5;
      lossPercent = 1;
    };
  };
}
