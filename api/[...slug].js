const { handleApi } = require('../lib/api-handler');

module.exports = async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  await handleApi(req, res, url);
};
