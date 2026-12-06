const { ethers } = require("ethers")

function createBlockchainService({
  networks,
  providerCacheTtl,
  sleep,
  now,
  confirmationTimeoutMs = 3 * 60 * 1000
}) {
  const txQueue = new Map()
  const rpcHealth = new Map()
  const providerCache = new Map()
/* =========================
QUEUE
========================= */
function queueTx(network, task) {
  const previous = txQueue.get(network) || Promise.resolve()

  const next = previous
    .catch(() => undefined)
    .then(task)
    .catch(err => {
      console.error("[QUEUE ERROR]", err)
      throw err
    })

  txQueue.set(network, next)

  next.finally(() => {
    if (txQueue.get(network) === next) {
      txQueue.delete(network)
    }
  }).catch(() => undefined)

  return next
}

/* =========================
RPC HEALTH
========================= */
function markRpcFailure(rpc) {
  rpcHealth.set(rpc, {
    failed: true,
    lastFail: now()
  })
}

function markRpcSuccess(rpc) {
  rpcHealth.set(rpc, {
    failed: false,
    lastSuccess: now()
  })
}

/* =========================
RPC SORT
========================= */
function sortRpcs(rpcs) {
  return [...rpcs].sort((a, b) => {
    const aData = rpcHealth.get(a)
    const bData = rpcHealth.get(b)

    if (!aData && !bData) {
      return 0
    }

    if (!aData) {
      return -1
    }

    if (!bData) {
      return 1
    }

    if (aData.failed && !bData.failed) {
      return 1
    }

    if (!aData.failed && bData.failed) {
      return -1
    }

    return 0
  })
}

/* =========================
RPC LIST
========================= */
function getRpcList(config) {
  const list = []

  if (config?.rpc) {
    list.push(config.rpc)
  }

  if (Array.isArray(config?.fallbackRpc)) {
    for (const rpc of config.fallbackRpc) {
      if (rpc && !list.includes(rpc)) {
        list.push(rpc)
      }
    }
  }

  return list
}

/* =========================
PROVIDER VALIDATION
========================= */
async function validateProvider(provider, timeout = 8000) {
  await Promise.race([
    provider.getBlockNumber(),
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error("RPC timeout")), timeout)
    )
  ])
}

/* =========================
DESTROY PROVIDER
========================= */
function destroyProvider(provider) {
  try {
    provider.removeAllListeners?.()
  } catch (_) {}

  try {
    provider.destroy?.()
  } catch (_) {}
}

/* =========================
CREATE PROVIDER
========================= */
async function createProvider(config) {
  if (!config) {
    throw new Error("Network config not found")
  }

  const cacheKey = config.slug || config.name
  const cached = providerCache.get(cacheKey)

  if (cached && now() - cached.createdAt < providerCacheTtl) {
    return cached.provider
  }

  const rpcs = sortRpcs(getRpcList(config))

  if (!rpcs.length) {
    throw new Error("No RPC configured")
  }

  let lastError = null

  for (const rpc of rpcs) {
    try {
      const network = ethers.Network.from({
        chainId: config.chainId,
        name: config.slug || config.name
      })

      const provider = new ethers.JsonRpcProvider(rpc, network)

      /* =========================
      FORCE INIT
      ========================= */
      await provider.getNetwork()

      /* =========================
      VALIDATE RPC
      ========================= */
      await validateProvider(provider)

      markRpcSuccess(rpc)

      providerCache.set(cacheKey, {
        provider,
        rpc,
        createdAt: now()
      })

      return provider
    } catch (err) {
      lastError = err
      markRpcFailure(rpc)
      console.error(`[RPC FAIL] ${rpc}`, err.message)
    }
  }

  throw lastError || new Error("All RPC failed")
}

/* =========================
REFRESH PROVIDER
========================= */
async function refreshProvider(network) {
  const config = networks[network]
  const cacheKey = config.slug || config.name
  const cached = providerCache.get(cacheKey)

  if (cached?.provider) {
    destroyProvider(cached.provider)
  }

  providerCache.delete(cacheKey)
  return createProvider(config)
}

/* =========================
GET WALLET
========================= */
async function getWallet(network) {
  const config = networks[network]
  const provider = await createProvider(config)
  return new ethers.Wallet(process.env.PRIVATE_KEY, provider)
}

/* =========================
GET ACTIVE RPC
========================= */
function getActiveRpc(network) {
  const config = networks[network]
  const cacheKey = config.slug || config.name
  const cache = providerCache.get(cacheKey)
  return cache?.rpc || "unknown"
}

/* =========================
RETRYABLE ERROR
========================= */
function isRetryableError(err) {
  const msg = String(err?.message || "").toLowerCase()
  const retryable = [
    "timeout",
    "network",
    "socket",
    "missing response",
    "gateway",
    "429",
    "503",
    "econnreset",
    "etimedout",
    "nonce expired",
    "replacement fee too low"
  ]

  return retryable.some(item => msg.includes(item))
}

/* =========================
WAIT TX
========================= */
async function waitTx(tx) {
  return Promise.race([
    tx.wait(),
    new Promise((_, reject) =>
      setTimeout(
        () => reject(new Error("TX confirmation timeout")),
        confirmationTimeoutMs
      )
    )
  ])
}

function formatEvmGasFee(receipt) {
  try {
    if (receipt?.fee) {
      return Number(
        ethers.formatEther(receipt.fee)
      ).toFixed(9).replace(/\.?0+$/, "")
    }

    const gasPrice =
      receipt?.effectiveGasPrice ||
      receipt?.gasPrice

    if (!receipt?.gasUsed || !gasPrice) {
      return ""
    }

    return Number(
      ethers.formatEther(
        receipt.gasUsed * gasPrice
      )
    ).toFixed(9).replace(/\.?0+$/, "")
  } catch (_) {
    return ""
  }
}

/* =========================
BUILD TX
========================= */
async function buildTx(
  wallet,
  to,
  amount,
  rewardType = "normal",
  retry = 1
) {

  const feeData =
    await wallet.provider.getFeeData()

  const tx = {
    to,
    value:
      typeof amount === "bigint"
        ? amount
        : ethers.parseEther(
            String(amount)
          )
  }

    /* =========================
    EIP-1559 GAS
    ========================= */
    if (
      feeData.maxFeePerGas &&
      feeData.maxPriorityFeePerGas
    ) {

      /* =========================
      NORMAL
      ========================= */
      let priorityMultiplier = 120n
      let maxFeeMultiplier = 150n

      /* =========================
      SUSPICIOUS
      ========================= */
      if (rewardType === "suspicious-mini") {

        priorityMultiplier = 100n
        maxFeeMultiplier = 105n

      }

      /* =========================
      RETRY #2
      ========================= */
      if (retry === 2) {

        priorityMultiplier = 110n
        maxFeeMultiplier = 120n

      }

      /* =========================
      RETRY #3+
      ========================= */
      if (retry >= 3) {

        priorityMultiplier = 130n
        maxFeeMultiplier = 170n

      }

      tx.maxPriorityFeePerGas =
        feeData.maxPriorityFeePerGas *
        priorityMultiplier / 100n

      tx.maxFeePerGas =
        feeData.maxFeePerGas *
        maxFeeMultiplier / 100n

    }

    /* =========================
    LEGACY GAS
    ========================= */
    else if (feeData.gasPrice) {

      /* =========================
      NORMAL
      ========================= */
      let gasMultiplier = 200n

      /* =========================
      SUSPICIOUS
      ========================= */
      if (rewardType === "suspicious-mini") {

        gasMultiplier = 110n

      }

      /* =========================
      RETRY #2
      ========================= */
      if (retry === 2) {

        gasMultiplier = 130n

      }

      /* =========================
      RETRY #3+
      ========================= */
      if (retry >= 3) {

        gasMultiplier = 170n

      }

      tx.gasPrice =
        feeData.gasPrice *
        gasMultiplier / 100n

    }

    return tx
  }

/* =========================
SEND TX WITH RETRY
========================= */
async function sendWithRetry(
  network,
  rewardType,
  txBuilder,
  retries = 3
) {
  let lastError = null

  for (let i = 0; i < retries; i += 1) {
    try {
      const wallet = await getWallet(network)
      const txData =await txBuilder(wallet,i + 1,rewardType)
      const tx = await wallet.sendTransaction(txData)

      return tx
    } catch (err) {
      lastError = err
      console.error(`[TX RETRY ${i + 1}]`, err.message)

      if (!isRetryableError(err)) {
        throw err
      }

      await refreshProvider(network)
      await sleep(1500)
    }
  }

  throw lastError
}


  return {
    txQueue,
    rpcHealth,
    providerCache,
    queueTx,
    markRpcFailure,
    markRpcSuccess,
    sortRpcs,
    getRpcList,
    validateProvider,
    destroyProvider,
    createProvider,
    refreshProvider,
    getWallet,
    getActiveRpc,
    isRetryableError,
    waitTx,
    formatEvmGasFee,
    buildTx,
    sendWithRetry
  }
}

module.exports = {
  createBlockchainService
}
