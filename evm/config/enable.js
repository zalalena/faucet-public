const networks = require("./networks")

const MODE = "M"

const manual = {
  sepolia: 1,
  bsc: 1,
  opbnb: 1,
  base: 1,
  arbitrum: 1,
  avalanche: 1,
  lenscan: 1,
  optimism: 1,
  polygon: 1,
  hyperliquid: 1,
  zksync: 1,
  celo: 1,
  berachain: 1,
  monad: 1,
  soneium: 1,
  megaeth: 1,
  robinhood: 1,
  "0g-galileo": 1,
  pharos: 1,
  humanity: 1,
  somnia: 1,
  gensyn: 1,
  fluent: 0,
  neura: 1,
  hoodi: 1,
  hpp: 1,
  "t-rex": 1,
  giwa: 1,
  ink: 1,
  unichain: 1,
  worldchain: 1,
  linea: 1,
  kiteai: 1,
  opn: 0,
  sei: 1,
  mantle: 1,
  plasma: 1,
  xlayer: 1,
  zetachain: 1,
  telos: 1,
  morph: 1,
  cronos: 1,
  sonic: 0,
  rise: 1,
  irys: 0,
  citrea: 1,
  story: 0,
  "xrpl-evm": 1,
  plume: 1,
  shardeum: 1,
  autheo: 1,
  qday: 1,
  zenith: 0,
  flow: 1,
  gnosis: 1,
  kaia: 1,
  xdc: 1,
  rootstock: 1,
  mode: 1,
  immutable: 0,
  ronin: 1,
  cyber: 1,
  metal: 1,
  qms: 1,
  lightchain: 1,
  flare: 1,
  kava: 1,
  stable: 1,
  galactica: 1,
  arc: 1,
  chiliz: 1,
  fraxtal: 1,
  gravity: 1,
  jovay: 1,
  conflux: 1,
  aurora: 1,
  sahara: 0,
  seismic: 0,
  rayls: 1,
  abstract: 1,
  crossfi: 0,
  shape: 1,
  metis: 1,
  elysium: 1,
  zora: 0
}

const enable = {}

if (MODE === "O") {

  for (const network in networks) {
    enable[network] = 1
  }

} else if (MODE === "F") {

  for (const network in networks) {
    enable[network] = 0
  }

} else {

  Object.assign(enable, manual)

}

module.exports = enable
