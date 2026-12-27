/* vi: set sw=4 ts=4:
 *
 * Test seams of xcacore (BTD-271), see test_seams.h
 */

#include "test_seams.h"

#ifdef BXC_PKI_TEST_SEAMS

static int nestedRollback;

static QString failedTable;
static int checkSkips, checkFailures, checks;

int TestSeams::tableChecks()
{
	return checks;
}

void TestSeams::failCheckOf(const QString &table, int skip, int times)
{
	failedTable = table;
	checkSkips = skip;
	checkFailures = times;
}

bool TestSeams::checkFails(const QString &table)
{
	checks++;
	if (table != failedTable || checkFailures <= 0)
		return false;
	if (checkSkips > 0) {
		checkSkips--;
		return false;
	}
	checkFailures--;
	return true;
}

void TestSeams::injectNestedRollback(int skip)
{
	nestedRollback = skip + 1;
}

bool TestSeams::injectionPending()
{
	return nestedRollback > 0;
}

bool TestSeams::nestedCommitRollsBack()
{
	return nestedRollback > 0 && --nestedRollback == 0;
}

static bool openFailure;

void TestSeams::failNextOpenAfterUnlock()
{
	openFailure = true;
}

bool TestSeams::openFailsAfterUnlock()
{
	bool fail = openFailure;
	openFailure = false;
	return fail;
}

std::function<void()> TestSeams::afterAuditKeyGenerated;

static bool lateOpenFailure;

void TestSeams::failNextOpenAfterModels()
{
	lateOpenFailure = true;
}

bool TestSeams::openFailsAfterModels()
{
	bool fail = lateOpenFailure;
	lateOpenFailure = false;
	return fail;
}

std::function<void()> TestSeams::duringMigration;
std::function<void()> TestSeams::duringAuditVerify;
std::function<void()> TestSeams::duringAuditCompute;
std::function<void()> TestSeams::duringAuditEntry;
std::function<void()> TestSeams::duringAuditSign;

static unsigned long ecParamsFailure;

void TestSeams::failNextEcParamsRead(unsigned long rv)
{
	ecParamsFailure = rv;
}

unsigned long TestSeams::ecParamsReadFailure()
{
	unsigned long rv = ecParamsFailure;
	ecParamsFailure = 0;
	return rv;
}

static bool privateKeyCreateFailure;

void TestSeams::failNextPrivateKeyCreate()
{
	privateKeyCreateFailure = true;
}

bool TestSeams::privateKeyCreateFails()
{
	bool fail = privateKeyCreateFailure;
	privateKeyCreateFailure = false;
	return fail;
}

static bool tokenSignatureFailure;

void TestSeams::failTokenSignatures(bool fail)
{
	tokenSignatureFailure = fail;
}

bool TestSeams::tokenSignatureFails()
{
	return tokenSignatureFailure;
}

static QByteArray nextKeyId;

void TestSeams::forceNextKeyId(const QByteArray &id)
{
	nextKeyId = id;
}

QByteArray TestSeams::forcedKeyId()
{
	QByteArray id = nextKeyId;
	nextKeyId.clear();
	return id;
}

static bool filterHash = false;

void TestSeams::forceFilterHash(bool on)
{
	filterHash = on;
}

bool TestSeams::filterHashForced()
{
	return filterHash;
}

#endif
