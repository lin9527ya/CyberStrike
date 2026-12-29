import { Page, PageBody, PageHeader } from '../components/page';
import { TaskLedger } from '../components/TaskLedger';

/** Global cross-session task ledger page; the ledger itself lives in `TaskLedger`. */
export function TasksView() {
  return (
    <Page>
      <PageHeader title="任务" subtitle="全局任务台账 · 跨会话状态机、审批与核查" />
      <PageBody className="!flex !min-h-0 !flex-col !overflow-hidden !pb-6 !pt-3">
        <TaskLedger />
      </PageBody>
    </Page>
  );
}
