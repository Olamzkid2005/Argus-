import { Confidence } from "../shared/types";
import type { NormalizedFinding } from "../shared/types";
export declare function findingHasProof(finding: NormalizedFinding): boolean;
export declare function isClosedDisposition(finding: Pick<NormalizedFinding, "status">): boolean;
export declare class ConfidenceEngine {
    promote(finding: NormalizedFinding): Confidence;
    shouldFinalize(finding: NormalizedFinding): boolean;
}
