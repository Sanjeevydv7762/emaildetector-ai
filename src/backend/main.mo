import Types "types/threat";
import ThreatApi "mixins/threat-api";
import List "mo:core/List";

actor {
  let history = List.empty<Types.ThreatAnalysisResult>();

  include ThreatApi(history);
};
