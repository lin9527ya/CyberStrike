import type { SessionSummary } from '../../api/types';
import { ConsolePane } from '../../components/ConsolePane';

/** Session workspace tab: the same console stream the bottom dock renders. */
export function ConsoleTab({ session }: { session: SessionSummary }) {
  return <ConsolePane session={session} />;
}
