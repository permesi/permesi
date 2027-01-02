// Cleanup runs before Actions kills job processes, while the private namespace lives.
// What the tests said stands: a failed cleanup is reported as a warning of the job.
const { spawnSync } = require("node:child_process");
const { join } = require("node:path");

const result = spawnSync("bash", [join(__dirname, "cleanup.sh")], { stdio: "inherit" });
if (result.error || result.status !== 0) {
  const reason = result.error
    ? result.error.message
    : `exit ${result.status ?? result.signal}`;
  console.log(`::warning title=Container cleanup::The job's container engine was not removed completely (${reason}).`);
}
