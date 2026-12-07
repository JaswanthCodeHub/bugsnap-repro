export default {
  test: {
    include: ["test/**/*.test.mjs"],
    globals: true,
    testTimeout: 15000,
    hookTimeout: 30000,
    fileParallelism: false,
  },
};
