import { generateKeyPairSync as genPair } from "node:crypto";
import * as nodeCrypto from "crypto";

export const legacyPair = () => genPair("rsa", { modulusLength: 2048 });
export const archiveKey = (b: Buffer) => nodeCrypto.createHash("md5").update(b).digest("hex");
