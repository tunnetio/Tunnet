// Prints the tunnetio/core checkout pinned by the root Cargo.lock, so the app
// builds against the same Core release as the rest of the workspace.
import { dirname, resolve } from "node:path";

type Metadata = {
  packages: { name: string; source: string | null; manifest_path: string }[];
};

const root = resolve(import.meta.dir, "../../..");
const cargo = Bun.spawnSync(
  [
    process.env.CARGO ?? "cargo",
    "metadata",
    "--format-version",
    "1",
    "--locked",
  ],
  { cwd: root, stderr: "inherit" },
);
if (cargo.exitCode !== 0) process.exit(cargo.exitCode ?? 1);
const metadata = JSON.parse(cargo.stdout.toString()) as Metadata;
const core = metadata.packages.find(
  (pkg) =>
    pkg.name === "tunnet-core" &&
    pkg.source?.startsWith("git+https://github.com/tunnetio/core"),
);
if (!core) {
  console.error("tunnet-core from tunnetio/core is not in Cargo.lock");
  process.exit(1);
}
console.log(dirname(dirname(dirname(core.manifest_path))));
