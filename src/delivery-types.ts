interface DeliveryCounts {
  requests: number;
  blocked: number;
  unanswered?: number;
}
export interface TrackDeliverySummary extends DeliveryCounts {
  byTrack: Record<string, DeliveryCounts>;
}
