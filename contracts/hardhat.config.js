// Compiles with the pinned npm solc 0.8.28 (solcjs), so builds need no compiler download.
require("@nomicfoundation/hardhat-ethers");
require("@nomicfoundation/hardhat-chai-matchers");
const { subtask } = require("hardhat/config");
const { TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD } = require("hardhat/builtin-tasks/task-names");

subtask(TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD, async (args, _hre, runSuper) => {
  if (args.solcVersion === "0.8.28") {
    return {
      compilerPath: require.resolve("solc/soljson.js"),
      isSolcJs: true,
      version: args.solcVersion,
      longVersion: require("solc/package.json").version,
    };
  }
  return runSuper();
});

module.exports = {
  solidity: { version: "0.8.28", settings: { optimizer: { enabled: true, runs: 200 }, evmVersion: "cancun" } },
  paths: { sources: "./src", tests: "./test", cache: "./cache", artifacts: "./artifacts" },
  networks: {
    // Chain clock starts one hour after the golden payload's submission_time, so the golden
    // credential's expiry window check holds no matter when CI runs.
    // Blocks may share a timestamp: the soak replay puts many L1 actions in one second.
    hardhat: { initialDate: "2026-11-02T10:14:03Z", allowBlocksWithSameTimestamp: true },
  },
};
