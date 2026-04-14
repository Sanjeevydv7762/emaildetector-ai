import type { Principal } from "@icp-sdk/core/principal";
export interface Some<T> {
    __kind__: "Some";
    value: T;
}
export interface None {
    __kind__: "None";
}
export type Option<T> = Some<T> | None;
export interface SenderSignals {
    spf: boolean;
    dkim: boolean;
    dmarc: boolean;
    domainTrust: bigint;
}
export interface ThreatAnalysisResult {
    threatScore: bigint;
    senderSignals: SenderSignals;
    indicators: Array<string>;
    timestamp: bigint;
    flaggedLinks: Array<FlaggedLink>;
    threatExplanation: string;
    classification: Classification;
}
export interface FlaggedLink {
    url: string;
    isMalicious: boolean;
    blockStatus: BlockStatus;
}
export enum BlockStatus {
    NotBlocked = "NotBlocked",
    Blocked = "Blocked",
    Unknown = "Unknown"
}
export enum Classification {
    Safe = "Safe",
    Spam = "Spam",
    Phishing = "Phishing",
    Suspicious = "Suspicious"
}
export interface backendInterface {
    analyzeEmail(emailContent: string): Promise<ThreatAnalysisResult>;
    clearHistory(): Promise<boolean>;
    getScanHistory(): Promise<Array<ThreatAnalysisResult>>;
}
