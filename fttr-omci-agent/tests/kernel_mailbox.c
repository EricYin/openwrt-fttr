/* SPDX-License-Identifier: GPL-2.0-only */
/* Test the actual Airoha kernel mailbox with the local shim. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include "fttr_mailbox.h"

int main(void)
{
	struct fttr_mailbox m = {0};
	u8 cmd[FTTR_COMMAND_SIZE] = {0};
	u8 status[FTTR_STATUS_SIZE];
	u8 request[FTTR_MAX_MESSAGE];
	u32 request_id;
	size_t request_len;
	const u8 answer[] = "abcdefghijklmnopqrstuv";
	bool enabled = true;
	u64 epoch = 5;

	cmd[0] = 1;
	cmd[4] = 7;
	cmd[6] = 21;
	assert(!fttr_mailbox_command(&m, cmd));
	assert(!fttr_mailbox_command(&m, cmd));
	cmd[4] = 8;
	assert(fttr_mailbox_command(&m, cmd) == -EBUSY);
	cmd[4] = 7;
	cmd[0] = 2;
	cmd[6] = 0;
	cmd[7] = 20;
	memset(cmd + 8, 0x61, 20);
	assert(!fttr_mailbox_command(&m, cmd));
	assert(!fttr_mailbox_command(&m, cmd));
	cmd[8] = 0x62;
	assert(fttr_mailbox_command(&m, cmd) == -EALREADY);
	cmd[6] = 20;
	cmd[7] = 1;
	assert(!fttr_mailbox_command(&m, cmd));
	assert(m.state == FTTR_READY);
	assert(fttr_mailbox_finish(&m, 7, 0, answer, 22) == -EBUSY);
	assert(fttr_mailbox_take(&m, &request_id, request, 20, &request_len) == -EMSGSIZE);
	assert(m.state == FTTR_READY);
	assert(!fttr_mailbox_take(&m, &request_id, request, sizeof(request), &request_len));
	assert(request_id == 7 && request_len == 21);
	assert(request[0] == 'a' && request[20] == 'b');
	assert(fttr_mailbox_take(&m, &request_id, request, sizeof(request), &request_len) == -EBUSY);
	assert(!fttr_mailbox_finish(&m, 7, 0, answer, 22));
	assert(!fttr_mailbox_finish(&m, 7, 0, answer, 22));
	assert(fttr_mailbox_finish(&m, 7, 1, answer, 22) == -EALREADY);
	fttr_mailbox_status(&m, status);
	assert(!memcmp(status, "FTUC\1\4", 6));
	assert(status[10] == 7 && status[12] == 21 && status[14] == 22);
	assert(status[17] == 11 && !memcmp(status + 18, answer, 11));
	cmd[0] = 3;
	cmd[6] = 11;
	assert(!fttr_mailbox_command(&m, cmd));
	fttr_mailbox_status(&m, status);
	assert(status[16] == 11 && status[17] == 11);
	assert(!memcmp(status + 18, answer + 11, 11));
	cmd[0] = 4;
	assert(!fttr_mailbox_command(&m, cmd));
	assert(!fttr_mailbox_command(&m, cmd));
	cmd[0] = 1;
	assert(fttr_mailbox_command(&m, cmd) == -EALREADY);
	fttr_mailbox_reset(&m);
	assert(m.state == FTTR_IDLE && !m.id && !m.last_released_id);
	cmd[0] = 1;
	cmd[4] = 9;
	cmd[6] = 2;
	assert(!fttr_mailbox_command(&m, cmd));
	fttr_mailbox_touch(&m, 100);
	assert(!fttr_mailbox_expire(&m, 159));
	assert(fttr_mailbox_expire(&m, 160));
	assert(m.state == FTTR_IDLE && m.last_released_id == 9);
	assert(fttr_mailbox_command(&m, cmd) == -EALREADY);
	/* A stopped poller is revoked, including its outstanding request. */
	cmd[4] = 10;
	assert(!fttr_mailbox_command(&m, cmd));
	assert(!fttr_mailbox_expire_lease(&m, &enabled, &epoch, 200, 319));
	assert(enabled && epoch == 5 && m.id == 10);
	assert(fttr_mailbox_expire_lease(&m, &enabled, &epoch, 200, 320));
	assert(!enabled && epoch == 6 && m.state == FTTR_IDLE && !m.id);
	assert(!fttr_mailbox_expire_lease(&m, &enabled, &epoch, 200, 400));
	assert(epoch == 6);
	/* Polling renews the lease independently of the transaction deadline. */
	enabled = true;
	assert(!fttr_mailbox_expire_lease(&m, &enabled, &epoch, 310, 320));
	assert(!fttr_mailbox_command(&m, cmd));
	fttr_mailbox_touch(&m, 320);
	assert(!fttr_mailbox_expire(&m, 379));
	assert(fttr_mailbox_expire(&m, 380));
	assert(enabled && epoch == 6);
	/* Expiry during processing rejects a late finish. */
	cmd[4] = 11;
	assert(!fttr_mailbox_command(&m, cmd));
	memset(cmd + 8, 0x7a, 2);
	cmd[0] = 2;
	cmd[6] = 0;
	cmd[7] = 2;
	assert(!fttr_mailbox_command(&m, cmd));
	assert(!fttr_mailbox_take(&m, &request_id, request, sizeof(request), &request_len));
	fttr_mailbox_touch(&m, 400);
	assert(!fttr_mailbox_expire(&m, 459));
	assert(fttr_mailbox_expire(&m, 460));
	assert(fttr_mailbox_finish(&m, 11, 0, answer, 4) == -EALREADY);
	/* Zero-length BEGIN transitions directly to READY; SELECT rejects OOB. */
	memset(cmd, 0, sizeof(cmd));
	cmd[0] = 1;
	cmd[4] = 12;
	assert(!fttr_mailbox_command(&m, cmd));
	assert(m.state == FTTR_READY);
	assert(!fttr_mailbox_take(&m, &request_id, NULL, 0, &request_len));
	assert(request_id == 12 && request_len == 0);
	assert(!fttr_mailbox_finish(&m, 12, 0, answer, 5));
	cmd[0] = 3;
	cmd[6] = 6;
	assert(fttr_mailbox_command(&m, cmd) == -EINVAL);
	fttr_mailbox_touch(&m, 500);
	assert(fttr_mailbox_expire(&m, 560));
	assert(fttr_mailbox_command(&m, cmd) == -EALREADY);
	cmd[0] = 4;
	assert(!fttr_mailbox_command(&m, cmd));
	puts("kernel mailbox tests passed");
	return 0;
}
