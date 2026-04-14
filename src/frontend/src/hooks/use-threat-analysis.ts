import { useActor } from "@caffeineai/core-infrastructure";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { createActor } from "../backend";
import type { ThreatAnalysisResult } from "../types/threat";

export function useThreatAnalysis() {
  const { actor } = useActor(createActor);
  const queryClient = useQueryClient();

  return useMutation<ThreatAnalysisResult, Error, string>({
    mutationFn: async (emailContent: string) => {
      if (!actor) throw new Error("Backend not ready");
      return actor.analyzeEmail(emailContent);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["scan-history"] });
    },
  });
}
