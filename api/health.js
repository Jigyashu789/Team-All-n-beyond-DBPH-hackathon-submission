// GET /api/health
const { handler, detector, model } = require("./_lib/common.js");
const metrics = require("../ml/metrics.json");

module.exports = handler(["GET"], async () => [200, {
  status: "ok",
  model_version: model.version,
  categories: detector.classes,
  threshold: detector.threshold,
  presence: { model: metrics.presence.model, test_accuracy: metrics.presence.test_accuracy, test_macro_f1: metrics.presence.test_macro_f1 },
  category: { model: metrics.category.model, test_accuracy: metrics.category.test_accuracy, test_macro_f1: metrics.category.test_macro_f1 },
}]);
