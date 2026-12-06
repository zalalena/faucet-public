function createPublicAdsRouter(express, staticOptions = {}) {
  const router = express.Router()

  router.use((_req, res) => res.sendStatus(404))

  return router
}

module.exports = { createPublicAdsRouter }
