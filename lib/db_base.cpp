/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2015 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QHash>
#include <QSet>
#include "db_base.h"
#include "index_check.h"
#include "ca_urls.h"
#include "crl_policy.h"
#include "database_model.h"
#include "issuer_state.h"
#include "profile_store.h"

#include <typeinfo>
#include "func.h"
#include "exception.h"
#include "XcaWarningCore.h"
#include "audit.h"
#include "importexport.h"
#include "pki_crl.h"
#include "pki_key.h"
#include "pki_x509.h"

#include <QDir>
#include <QDebug>
#include <QMimeData>
#include <QFileInfo>

void db_base::restart_timer()
{
	if (!IS_GUI_APP)
		return;

	maintenanceTimer.setSingleShot(true);

	maintenanceTimer.setInterval(1000);
	maintenanceTimer.start();
}

db_base::db_base(const char *classname)
	:QAbstractItemModel()
{
	rootItem = new pki_base(QString("ROOTitem(%1)").arg(classname));
	treeItem = new pki_base(QString("TREEitem(%1)").arg(classname));
	class_name = classname;
	connect(&maintenanceTimer, SIGNAL(timeout()),
		this, SLOT(timerMaintenance()));
	restart_timer();
}

db_base::~db_base()
{
	saveHeaderState();
	qDeleteAll(allHeaders);
	delete rootItem;
	delete treeItem;
	qDeleteAll(retired);
}

pki_base *db_base::newPKI(enum pki_type)
{
	return new pki_base();
}

void db_base::createSuccess(const pki_base *pki) const
{
	if (!pki)
		return;

	if (Settings["suppress_messages"])
		return;

	XCA_INFO(pki->getMsg(pki_base::msg_create).arg(pki->getIntName()));
}

void db_base::remFromCont(pki_base *pki)
{
	QModelIndex idx = index(pki);
	if (!idx.isValid())
		return;
	pki_base *parent_pki = pki->getParent();
	int row = rownumber(pki);

	beginRemoveRows(parent(idx), row, row);
	parent_pki->takeChild(pki);
	rootItem->takeChild(pki);
	endRemoveRows();
	emit columnsContentChanged();
}

QString db_base::sqlItemSelector()
{
	QStringList sl;
	QString selector;

	foreach(enum pki_type pt, pkitype)
		sl << QString("type=%1").arg(pt);

	return sl.join(" OR ");
}

static QList<db_base::SkippedRow> skippedRows;

QList<db_base::SkippedRow> db_base::takeSkippedRows()
{
	QList<SkippedRow> rows;
	rows.swap(skippedRows);
	return rows;
}

QString db_base::skippedRowsText(const QList<SkippedRow> &rows)
{
	QStringList lines;
	for (const SkippedRow &r : rows)
		lines << QString("%1 %2: %3").arg(r.type, r.id,
				r.reason.simplified());
	return tr("%n row(s) of the database cannot be read and were left "
		"out:", "", rows.size()) + "\n" + lines.join("\n");
}

static QString rowType(enum pki_type t)
{
	switch (t) {
	case asym_key: return "key";
	case x509_req: return "request";
	case x509: return "certificate";
	case revocation: return "crl";
	case tmpl: return "template";
	case smartCard: return "token";
	default: return "item";
	}
}

/* The result of the view "view_<view>". The program reads with this text of
 * its own, not through the view of the database file, which anybody who can
 * write the file can replace (BTD-372). The schema creates the views from it
 * for other readers of the file. */
QString db_base::viewSelect(const QString &view)
{
	static const QHash<QString, QString> selects {
		{ "public_keys", "SELECT "
			"items.id, items.name, items.type AS item_type, items.date, "
			"items.source, items.comment, "
			"public_keys.type as key_type, public_keys.len, public_keys.\"public\", "
			"private_keys.ownPass, "
			"tokens.card_manufacturer, tokens.card_serial, tokens.card_model, "
			"tokens.card_label, tokens.slot_label, tokens.object_id "
			"FROM public_keys LEFT JOIN items ON public_keys.item = items.id "
			"LEFT JOIN private_keys ON private_keys.item = public_keys.item "
			"LEFT JOIN tokens ON public_keys.item = tokens.item" },
		{ "certs", "SELECT "
			"items.id, items.name, items.type, items.date AS item_date, "
			"items.source, items.comment, "
			"x509super.pkey, "
			"certs.serial AS certs_serial, certs.issuer, certs.ca, certs.cert, "
			"authority.template, authority.crlExpire, "
			"authority.crlNo AS auth_crlno, authority.crlDays, authority.dnPolicy, "
			"revocations.serial, revocations.date, revocations.invaldate, "
			"revocations.crlNo, revocations.reasonBit "
			"FROM certs LEFT JOIN items ON certs.item = items.id "
			"LEFT JOIN x509super ON x509super.item = certs.item "
			"LEFT JOIN authority ON authority.item = certs.item "
			"LEFT JOIN revocations ON revocations.caId = certs.issuer "
			"AND revocations.serial = certs.serial" },
		{ "requests", "SELECT "
			"items.id, items.name, items.type, items.date, "
			"items.source, items.comment, "
			"x509super.pkey, "
			"requests.request, requests.signed "
			"FROM requests LEFT JOIN items ON requests.item = items.id "
			"LEFT JOIN x509super ON x509super.item = requests.item" },
		{ "crls", "SELECT "
			"items.id, items.name, items.type, items.date, "
			"items.source, items.comment, "
			"crls.num, crls.issuer, crls.crl "
			"FROM crls LEFT JOIN items ON crls.item = items.id " },
		{ "templates", "SELECT "
			"items.id, items.name, items.type, items.date, "
			"items.source, items.comment, "
			"templates.version, templates.template "
			"FROM templates LEFT JOIN items ON templates.item = items.id" },
		{ "private", "SELECT "
			"name, private FROM private_keys JOIN items ON "
			"items.id = private_keys.item" },
	};
	Q_ASSERT(selects.contains(view));
	return selects[view];
}

void db_base::loadContainer()
{
	XSqlQuery q;
	QString stmt;

	try {
	QString select = viewSelect(sqlHashTable);
	/* A damaged index must not join a key to another certificate
	 * (BTD-372): every table but items, which is read by its rowid, is
	 * then read as it is. The subquery gets an index of its own */
	if (IndexCheck::anyProblem()) {
		select.replace(QRegularExpression("LEFT JOIN (?!items)(\\w+) ON"),
			"LEFT JOIN (SELECT * FROM \\1 NOT INDEXED "
			"LIMIT -1 OFFSET 0) AS \\1 ON");
		select.replace(QRegularExpression("FROM (\\w+) LEFT JOIN"),
			"FROM \\1 NOT INDEXED LEFT JOIN");
	}
	SQL_PREPARE(q, select);
	execOrThrow(q);
	/* an item with two rows (two rows of a joined table) */
	QSet<quint64> ids;

	while (nextOrThrow(q)) {
		/* the first row counts; a second one would take the object
		 * of the first out of the tree (BTD-372) */
		quint64 id = q.value(VIEW_item_id).toULongLong();
		if (ids.contains(id)) {
			qWarning() << "Second row of item" << id << "in"
				<< sqlHashTable << "ignored";
			continue;
		}

		enum pki_type t;
		QSqlRecord rec = q.record();
		t = (enum pki_type)q.value(VIEW_item_type).toInt();
		pki_base *pki = newPKI(t);
		/* a reload refreshes the object of a known row in place, so
		 * a pointer held across it stays the object of its row
		 * (BTD-238); restoreSql() replaces every loaded field */
		pki_base *known = Store.find(id);
		bool reuse = known && typeid(*known) == typeid(*pki);
		if (reuse) {
			delete pki;
			pki = known;
			pki->clear();
			pki->setParent(nullptr);
		}
		try {
			pki->restoreSql(rec);
		} catch (errorEx &ex) {
			/* a row that does not decode is left out, never
			 * loaded as an empty object (BTD-95); reported once
			 * per load with the others (BTD-209) */
			if (reuse)
				retire(pki);
			else
				delete pki;
			skippedRows << SkippedRow{ rowType(t),
				q.value(VIEW_item_id).toString(),
				ex.getString() };
			continue;
		}
		/* only a row that loaded: else the next one may */
		ids << id;
		rootItem->insert(pki);
		treeItem->insert(pki);
		if (!reuse)
			Store.add(q.value(VIEW_item_id), pki);
	}
	} catch (errorEx &ex) {
		database_model::loadFailed(ex.getString());
	}

	QString view = Settings[class_name + "_hdView"];
	if (view.isEmpty()) {
		for (int i=0; i< allHeaders.count(); i++) {
			allHeaders[i]->reset();
		}
	} else {
		allHeaders.fromData(view);
	}
	restart_timer();
	emit columnsContentChanged();
}

/* An object whose row is gone: out of the Store, but kept until the
 * database closes, because a handler may still hold it across a dialog
 * (BTD-238); the services refuse it as missing_object */
void db_base::retire(pki_base *pki)
{
	Store.remove(pki->getSqlItemId());
	pki->clear();
	pki->setParent(nullptr);
	if (!retired.contains(pki))
		retired << pki;
}

/* The objects of the last good load, in their places, and whatever the
 * stopped load added beside them (BTD-371) */
void db_base::keepLastLoad(const QList<pki_base *> &before,
		const QHash<pki_base *, QList<pki_base *>> &tree)
{
	QList<pki_base *> all;
	QSet<pki_base *> seen, placed;

	for (pki_base *pki : before + rootItem->getChildItems()) {
		if (seen.contains(pki) ||
		    Store.find(pki->getSqlItemId().toULongLong()) != pki)
			continue;
		seen << pki;
		all << pki;
	}
	rootItem->clear();
	treeItem->clear();
	for (pki_base *pki : all) {
		pki->clear();
		rootItem->insertAt(rootItem->childCount(), pki);
	}
	for (pki_base *node : QList<pki_base *>{ treeItem } + all) {
		for (pki_base *child : tree.value(node)) {
			if (!seen.contains(child) || placed.contains(child))
				continue;
			node->insertAt(node->childCount(), child);
			placed << child;
		}
	}
	for (pki_base *pki : all) {
		if (!placed.contains(pki))
			treeItem->insertAt(treeItem->childCount(), pki);
	}
}

void db_base::reloadContainer(const QList<enum pki_type> &typelist)
{
	bool match = false;
	QList<enum pki_type> all_types = pkitype + pkitype_depends;
	foreach(enum pki_type t, typelist) {
		if (all_types.contains(t)) {
			match = true;
			break;
		}
	}
	if (!match)
		return;
	qDebug() << "RELOAD" << class_name << all_types << typelist;
	QList<pki_base *> before = rootItem->getChildItems();
	/* who hangs below whom, in case the load stops part way */
	QHash<pki_base *, QList<pki_base *>> tree;
	tree[treeItem] = treeItem->getChildItems();
	for (pki_base *pki : before)
		tree[pki] = pki->getChildItems();
	/* the rows load inside the reset bracket: views and proxies read
	 * the new rows at modelReset (BTD-239) */
	beginResetModel();
	rootItem->clear();
	treeItem->clear();
	loadContainer();
	/* the objects whose row is gone: out of the Store and the model.
	 * After a load that stopped part way nothing is gone for certain */
	if (database_model::load_incomplete) {
		keepLastLoad(before, tree);
	} else {
		for (pki_base *pki : before) {
			if (rootItem->indexOf(pki) == -1 && Store.find(
					pki->getSqlItemId().toULongLong()) == pki)
				retire(pki);
		}
	}
	endResetModel();
	database_model::reportLoadFailure();
	QList<SkippedRow> rows = takeSkippedRows();
	if (!rows.isEmpty())
		XCA_WARN(skippedRowsText(rows));
}

void db_base::updateHeaders()
{
	QString s = allHeaders.toData();

	qDeleteAll(allHeaders);
	allHeaders = getHeaders();
	allHeaders.fromData(s);
}

dbheaderList db_base::getHeaders()
{
	dbheaderList h;
	/* "No." handled in XcaProxyModel */
	h << new dbheader(HD_internal_name, true, tr("Internal name"))
	  << new num_dbheader(HD_counter, false, tr("No."))
	  << new num_dbheader(HD_primary_key, false, tr("Primary key"),
			tr("Database unique number"))
	  << new date_dbheader(HD_creation, false, tr("Date"),
			tr("Date of creation or insertion"))
	  << new dbheader(HD_source, false, tr("Source"),
			tr("Generated, Imported, Transformed"))
	  << new dbheader(HD_comment, false, tr("Comment"),
			tr("First line of the comment field"));
	return h;
}

void db_base::saveHeaderState()
{
	/* also from the destructor: settings that cannot be read must not
	 * end the program (BTD-371) */
	try {
		if (QSqlDatabase::database().isOpen())
			Settings[class_name + "_hdView"] = allHeaders.toData();
	} catch (errorEx &ex) {
		qWarning() << "The column layout is not saved:" << ex.getString();
	}
}

void db_base::setVisualIndex(int i, int visualIndex)
{
	if (colResizing)
		return;
	allHeaders[i]->visualIndex = visualIndex;
}

void db_base::sectionResized(int i, int,  int newSize)
{
	if (!allHeaders[i]->show || newSize <= 0 || colResizing)
		return;
	allHeaders[i]->size = newSize;
}

bool db_base::fixedHeaderSize(int sect)
{
	return allHeaders[sect]->size != -1;
}

void db_base::sortIndicatorChanged(int logicalIndex, Qt::SortOrder order)
{
	int max = allHeaders.count();
	if (!isValidCol(logicalIndex))
		return;
	for (int i=0; i<max; i++) {
		allHeaders[i]->sortIndicator = -1;
	}
	allHeaders[logicalIndex]->sortIndicator = order;
}

pki_base *db_base::insertPKI(pki_base *pki)
{
	QString filename = pki->getFilename();
	if (!filename.isEmpty()) {
		pki->selfComment(tr("Import from: %1").arg(filename));
		pki->setFilename(QString());
	}
	Transaction;
	TransThrow();
	QSqlError e;
	try {
		e = pki->insertSql();
	} catch (...) {
		pki->clearSqlItemId();
		throw;
	}
	if (e.isValid()) {
		pki->clearSqlItemId();
		throwSqlError(e, tr("The item '%1' could not be stored")
				.arg(pki->getIntName()));
	}
	storeInMemory(pki);
	/* a failed commit rolled back and unstored it (BTD-142) */
	TransCommitThrow();
	restart_timer();
	emit columnsContentChanged();
	return pki;
}

void db_base::storeInMemory(pki_base *pki)
{
	Store.add(pki->getSqlItemId(), pki);
	/* before inToCont(): its own undo actions run first */
	DbTransaction::onRollback([this, pki]() { unstore(pki); });
	inToCont(pki);
}

bool db_base::isStored(const pki_base *pki) const
{
	return pki && pki->getSqlItemId().isValid() &&
		Store.find(pki->getSqlItemId().toULongLong()) == pki;
}

void db_base::removeItem(pki_base *pki)
{
	QVariant id = pki->getSqlItemId();
	Transaction;
	TransThrow();
	QSqlError e = pki->deleteSql();
	if (e.isValid())
		throwSqlError(e, tr("The item '%1' could not be deleted")
				.arg(pki->getIntName()));
	AffectedItems(id);
	/* memory only after the COMMIT: a rollback leaves it alone */
	DbTransaction::afterCommit([this, pki, id]() {
		remFromCont(pki);
		Store.remove(id);
		delete pki;
	});
	TransCommitThrow();
}

void db_base::unstore(pki_base *pki)
{
	remFromCont(pki);
	Store.remove(pki->getSqlItemId());
	pki->clearSqlItemId();
	/* the database's until the caller deletes or claims it, freed at
	 * the next request or on close (BTD-228): nobody freed an object
	 * of an outer transaction that a later step rolled back (bxc-pki
	 * runInTransaction) */
	pki_base::addUnstored(pki);
}

void db_base::insertChild(pki_base *child, pki_base *parent)
{
	QModelIndex idx = QModelIndex();
	pki_base *curr_parent = child->getParent();

	if (!parent || parent == child)
		parent = treeItem;

	if (parent != treeItem && treeview)
		idx = index(parent);

	if (curr_parent) {
		int row = curr_parent->indexOf(child);
		beginMoveRows(index(curr_parent), row, row, idx, 0);
		curr_parent->takeChild(child);
	} else {
		beginInsertRows(idx, 0, 0);
	}
	rootItem->insert(child);
	parent->insert(child);

	if (curr_parent)
		endMoveRows();
	else
		endInsertRows();

	qDebug() << "insertChild" << *child << "To parent" << *parent
		 << "From" << (curr_parent ? QString(*curr_parent) : "NEW")
		 << "COUNT root" << rootItem->childCount()
		 << "Count tree" << treeItem->childCount();
}

/* An item back at the top-level row it had, e.g. one the import dialog
 * got back from a failed store step (BTD-147); insertChild() prepends */
void db_base::insertChildAt(pki_base *child, int row)
{
	pki_base *parent = treeview ? treeItem : rootItem;
	row = qBound(0, row, parent->childCount());
	beginInsertRows(QModelIndex(), row, row);
	if (treeview) {
		rootItem->insert(child);
		treeItem->insertAt(row, child);
	} else {
		rootItem->insertAt(row, child);
		treeItem->insert(child);
	}
	endInsertRows();
}

int db_base::rownumber(const pki_base *child) const
{
	pki_base *parent = treeview ? child->getParent() : rootItem;
	return parent ? parent->indexOf(child) : 0;
}

/* Does all the linking from existing keys, crls, certs
 * to the new imported or generated item
 * called before the new item will be inserted into the database
 */
void db_base::inToCont(pki_base *pki)
{
	insertChild(pki);
}

pki_base *db_base::getByName(QString desc)
{
	QList<pki_base*> list = Store.sqlSELECTpki<pki_base>(
		QString("SELECT id FROM items%1 WHERE name=? AND del=0 AND ")
			.arg(IndexCheck::avoidIndex()) +
			sqlItemSelector(),
		QList<QVariant>() << QVariant(desc));
	return list.isEmpty() ? NULL : list[0];
}

pki_base *db_base::getByReference(pki_base *refpki)
{
	if (refpki == NULL)
		return NULL;
	QList<pki_base*> list = Store.sqlSELECTpki<pki_base>(
		QString("SELECT item FROM %1%2 WHERE hash=?")
			.arg(sqlHashTable, IndexCheck::avoidIndex()),
		QList<QVariant>() << QVariant(refpki->hash()));
	foreach(pki_base *pki, list) {
		if (refpki->compare(pki))
			return pki;
	}
	return NULL;
}

pki_base *db_base::insert(pki_base *item)
{
	return insertPKI(item);
}

bool db_base::dump(const QString &dir) const
{
	QString dirname = dir + "/" + class_name;
	QDir d(dirname);
	if (!d.exists() && !d.mkdir(dirname)) {
		throw errorEx(tr("Could not create directory %1")
				.arg(nativeSeparator(dirname)));
	}

	try {
		foreach(pki_base *pki, Store.getAll<pki_base>()) {
			if (pkitype.contains(pki->getType()))
				pki->writeDefault(dirname);
		}
	}
	catch (errorEx &err) {
		XCA_ERROR(err);
		return false;
	}
	return true;
}

QModelIndex db_base::index(int row, int column,
			const QModelIndex &parent) const
{
	pki_base *parentItem = treeview ? treeItem : rootItem;

	/* No index for a column the model does not have: the view's proxy
	 * maps columns without a bounds check (BTD-227) */
	if (column < 0 || column >= allHeaders.size())
		return QModelIndex();
	/* Children hang below the first column of a row, and only in the
	 * tree view (BTD-231): rowCount() of any other parent is 0 */
	if (parent.isValid() && (!treeview || parent.column() != 0))
		return QModelIndex();
	if (parent.isValid())
		parentItem = fromIndex(parent);

	pki_base *childItem = parentItem->child(row);
	return childItem ? createIndex(row, column, childItem) : QModelIndex();
}

QModelIndex db_base::index(pki_base *pki) const
{
	if (!pki || pki == treeItem || rootItem->indexOf(pki) == -1)
		return QModelIndex();
	return createIndex(rownumber(pki), 0, pki);
}

QModelIndex db_base::parent(const QModelIndex &idx) const
{
	if (!idx.isValid())
		return QModelIndex();

	pki_base *childItem = fromIndex(idx);
	pki_base *parentItem = childItem->getParent();

	if (parentItem == treeItem || !treeview)
		parentItem = NULL;

	return index(parentItem);
}

int db_base::rowCount(const QModelIndex &parent) const
{
	pki_base *parentItem = treeview ? treeItem : rootItem;

	if (parent.isValid())
		parentItem = treeview && parent.column() == 0 ?
				fromIndex(parent) : NULL;

	return parentItem ? parentItem->childCount() : 0;
}

int db_base::columnCount(const QModelIndex &) const
{
	return allHeaders.count();
}

QVariant db_base::data(const QModelIndex &index, int role) const
{
	if (!index.isValid())
		return QVariant();
	dbheader *hd = allHeaders[index.column()];
	pki_base *item = fromIndex(index);
	switch (role) {
		case Qt::EditRole:
		case Qt::DisplayRole:
			if (hd->id==HD_internal_name || item->isVisible()==1)
				return item->column_data(hd);
			break;
		case Qt::DecorationRole:
			return item->getIcon(hd);
		case Qt::TextAlignmentRole:
			return int(hd->alignment() | Qt::AlignVCenter);
		case Qt::BackgroundRole:
			return item->bg_color(hd);
		case Qt::UserRole:
			return item->isVisible() != 0 && (!Settings["hide_unusable"] || !item->unusable());
		case Qt::ToolTipRole:
			if (hd->id==HD_internal_name || item->isVisible()==1)
				return item->column_tooltip(hd);
			break;
	}
	return QVariant();
}
static QVariant getHeaderViewInfo(dbheader *h)
{
	return QVariant(
#if 0
	QString("H[%1] Show:%2%3 Size:%4 VI:%5 Indi:%6").
		arg(sect).arg(h->show).arg(h->showDefault).arg(h->size).
		arg(h->visualIndex).arg(h->sortIndicator)
#else
	h->getTooltip()
#endif
	);
}

void db_base::changeView()
{
	beginResetModel();
	treeview = !treeview;
	endResetModel();
}

QVariant db_base::headerData(int section, Qt::Orientation orientation,
		int role) const
{
	if (!isValidCol(section))
		return QVariant();
	if (orientation == Qt::Horizontal) {
		switch (role) {
		case Qt::DisplayRole:
			return QVariant(allHeaders[section]->getName());
		case Qt::ToolTipRole:
			return getHeaderViewInfo(allHeaders[section]);
		}
	}
	return QVariant();
}

Qt::ItemFlags db_base::flags(const QModelIndex &index) const
{
	if (!index.isValid())
		return Qt::NoItemFlags;

	Qt::ItemFlags flags = QAbstractItemModel::flags(index) |
				Qt::ItemIsDragEnabled;
	pki_base *item = fromIndex(index);
	if (item->isVisible() == 2)
		flags &= ~Qt::ItemIsEnabled;
	else if (index.column() == 0)
		flags |= Qt::ItemIsEditable;
	return flags;
}

bool db_base::setData(const QModelIndex &index, const QVariant &value, int role)
{
	if (!index.isValid() || role != Qt::EditRole)
		return false;
	try {
		rename(ServiceContext::localUser(ServiceContext::gui),
			fromIndex(index), value.toString());
		return true;
	} catch (errorEx &err) {
		XCA_ERROR(err);
	}
	return false;
}

static QString itemId(const pki_base *pki)
{
	return pki && pki->getSqlItemId().isValid() ?
		pki->getSqlItemId().toString() : QString();
}

void db_base::writeNameComment(pki_base *pki)
{
	XSqlQuery q;

	SQL_PREPARE(q, "UPDATE items" + IndexCheck::avoidIndex() +
			" SET name=?, comment=? WHERE id=?");
	q.bindValue(0, pki->getIntName());
	q.bindValue(1, pki->getComment());
	q.bindValue(2, pki->getSqlItemId());
	execOrThrow(q, tr("The item '%1' could not be updated")
			.arg(pki->getIntName()));
	AffectedItems(pki->getSqlItemId());
}

void db_base::rename(const ServiceContext &ctx, pki_base *pki,
			const QString &name)
{
	updateProperties(ctx, pki, name, pki ? pki->getComment() : QString());
}

void db_base::updateProperties(const ServiceContext &ctx, pki_base *pki,
			const QString &name, const QString &comment)
{
	QString oldName = pki ? pki->getIntName() : QString();
	QString oldComment = pki ? pki->getComment() : QString();
	bool newName = !pki || name != oldName;
	bool newComment = pki && comment != oldComment;
	AuditParams renameParams, commentParams;

	if (!newName && !newComment)
		return;
	renameParams.set("name", name);
	if (pki)
		renameParams.set("old_name", oldName);
	commentParams.set("name", name);
	auditedTransaction(ctx, newName ? "object.rename" :
			"object.update_comment", auditObjectType(pki),
			itemId(pki), newName ? renameParams :
			commentParams, [&]() {
		if (pki && !pkitype.contains(pki->getType()))
			throw serviceError("wrong_object_type",
				tr("The item does not belong to this list"));
		if (!isStored(pki))
			throw serviceError("missing_object",
				tr("The item is not in the database"));
		pki->setIntName(name);
		pki->setComment(comment);
		DbTransaction::onRollback([pki, oldName, oldComment]() {
			pki->setIntName(oldName);
			pki->setComment(oldComment);
		});
		writeNameComment(pki);
		if (newName)
			AuditLog::append(ctx, "object.rename",
				auditObjectType(pki), itemId(pki),
				renameParams);
		if (newComment)
			AuditLog::append(ctx, "object.update_comment",
				auditObjectType(pki), itemId(pki),
				commentParams);
	});
	emitDataChanged(pki);
}

void db_base::emitDataChanged(pki_base *pki)
{
	pki->recheckVisibility();

	QModelIndex i, j;
	i = index(pki);
	j = index(i.row(), allHeaders.size() - 1, i.parent());
	emit dataChanged(i, j);
	emit pkiChanged(pki);
	restart_timer();
}

/* The objects that refer to pki and stay when it is deleted */
static QList<pki_base *> dependentsOf(pki_base *pki, int *revocations)
{
	QList<pki_base *> list;
	QList<QVariant> id { pki->getSqlItemId() };

	*revocations = 0;
	if (dynamic_cast<pki_key *>(pki)) {
		foreach(pki_x509super *x, Store.sqlSELECTpki<pki_x509super>(
				"SELECT item FROM x509super WHERE pkey=?", id))
			list << x;
	} else if (dynamic_cast<pki_x509 *>(pki)) {
		foreach(pki_x509 *x, Store.sqlSELECTpki<pki_x509>(
				"SELECT item FROM certs WHERE issuer=? AND item<>?",
				id + id))
			list << x;
		foreach(pki_crl *x, Store.sqlSELECTpki<pki_crl>(
				"SELECT item FROM crls WHERE issuer=?", id))
			list << x;
		XSqlQuery q;
		SQL_PREPARE(q, "SELECT COUNT(*) FROM revocations" + noIndex() + " WHERE caId=?");
		q.bindValue(0, id[0]);
		q.exec();
		QSqlError e = q.lastError();
		if (e.isValid())
			throwSqlError(e, QObject::tr("The revocations of the CA could "
				"not be counted"));
		if (q.next())
			*revocations = q.value(0).toInt();
	}
	return list;
}

#ifdef BXC_PKI_TEST_SEAMS
std::function<bool(pki_base *)> db_base::tokenDeleteHook{};
std::function<TokenDeletion(pki_base *)> db_base::tokenPrepareHook{};
#endif

/* After the COMMIT of deleteItems(): the objects found on a token are
 * deleted there; one failure entry token.delete per object left on its
 * token (BTD-272) */
struct TokenStep
{
	DeleteResult::Deleted object;
	std::function<void()> destroy;
};

static void destroyOnToken(const ServiceContext &ctx,
		const QList<TokenStep> &steps, QStringList *errors)
{
	for (const TokenStep &step : steps) {
		try {
			step.destroy();
		} catch (errorEx &err) {
			if (errors)
				*errors << QString("%1: %2").arg(
					step.object.name, err.getString());
			AuditLog::appendFailure(ctx, "token.delete",
				step.object.objectType, step.object.id,
				AuditParams().set("name", step.object.name)
					.set("on_token", true), "token_error");
		}
	}
}

DeleteResult db_base::deleteItems(const ServiceContext &ctx,
			const QList<pki_base *> &items, bool fromToken)
{
	DeleteResult result;
	DeleteResult::Deleted current;
	QString action = "object.delete";
	AuditParams params;
	QMap<pki_base *, TokenDeletion> onToken;
	QMap<pki_base *, QString> tokenFailed;
	QList<TokenStep> tokenSteps;

	try {
		if (items.isEmpty())
			throw serviceError("nothing_to_delete",
				tr("No item selected"));
		foreach(pki_base *pki, items) {
			current.objectType = auditObjectType(pki);
			current.id = itemId(pki);
			current.name = pki ? pki->getIntName() : QString();
			action = pki && pki->getType() == tmpl ?
				"template.delete" : "object.delete";
			if (pki && !pkitype.contains(pki->getType()))
				throw serviceError("wrong_object_type",
					tr("The item does not belong to this list"));
			if (!isStored(pki) || items.count(pki) > 1)
				throw serviceError("missing_object",
					tr("The item is not in the database"));
		}
		/* a deletion through a damaged index removes the row of
		 * another item (BTD-372) */
		IndexCheck::gateDeletion();
		/* After every check, so a rejected call never touches the
		 * token, and before the transaction: the question and the
		 * login of the token run while no database lock is held
		 * (BTD-273). Nothing is deleted on the token yet. A failure
		 * here is reported and recorded; the database deletion goes
		 * on (BTD-128). */
		if (fromToken) {
			foreach(pki_base *pki, items) {
				try {
#ifdef BXC_PKI_TEST_SEAMS
					if (tokenPrepareHook) {
						onToken[pki] =
							tokenPrepareHook(pki);
						continue;
					}
#endif
					onToken[pki] =
						pki->prepareTokenDeletion();
				} catch (errorEx &err) {
					tokenFailed[pki] = err.getString();
				}
			}
		}
		Transaction;
		TransThrow();
		foreach(pki_base *pki, items) {
			int revocations;
			current.objectType = auditObjectType(pki);
			current.id = itemId(pki);
			current.name = pki->getIntName();
			action = pki->getType() == tmpl ? "template.delete" :
							"object.delete";
			params = AuditParams();
			params.set("name", current.name);
			pki_x509 *ca = dynamic_cast<pki_x509 *>(pki);
			if (ca && ca->countsAsCA()) {
				params.set("issuer_id", IssuerState::issuerId(ca));
				/* the assignments of the issuer and the CA
				 * certificate that carries them on; empty
				 * ca_id: none is left (BTD-344) */
				QStringList profiles = ProfileStore::assigned(
						ca, "profile");
				QStringList policies = ProfileStore::assigned(
						ca, "policy");
				if (!profiles.isEmpty())
					params.set("profile", profiles.join(","));
				if (!policies.isEmpty())
					params.set("policies", policies.join(","));
				QVariant heir = IssuerState::heir(ca);
				if (heir.isValid() && !(profiles.isEmpty() &&
							policies.isEmpty()))
					params.set("ca_id", heir.toLongLong());
				/* with the last generation the URLs (BTD-354)
				 * and the CRL settings go, too */
				if (!heir.isValid())
					CaUrls::deletionParams(ca, params);
				CrlPolicy::deletionParams(ca, !heir.isValid(),
							params);
			}

			QList<pki_base *> deps = dependentsOf(pki, &revocations);
			int count = 0;
			foreach(pki_base *d, deps) {
				if (items.contains(d))
					continue;
				count++;
				if (!result.dependents.contains(d))
					result.dependents << d;
			}
			params.set("dependents", count);
			if (pki->getType() == x509)
				params.set("revocations", revocations);

			if (fromToken) {
				if (tokenFailed.contains(pki)) {
					result.tokenErrors << QString("%1: %2")
						.arg(current.name, tokenFailed[pki]);
					params.set("warning", "token_delete_failed");
				}
				/* found and confirmed: deleted on the token
				 * after the COMMIT */
				bool found = onToken.value(pki).found;
				params.set("on_token", found);
				if (found)
					tokenSteps << TokenStep{ current,
						onToken.value(pki).destroy };
			}
			removeItem(pki);
			AuditLog::append(ctx, action, current.objectType,
					current.id, params);
			result.deleted << current;
			result.revocations += revocations;
		}
		/* the token after the database: a rollback leaves every
		 * object on its token (BTD-272). Inside a caller's
		 * transaction this waits for the caller's COMMIT; the errors
		 * then reach only the audit log. */
		if (!tokenSteps.isEmpty()) {
			auto errors = std::make_shared<QStringList>();
			bool outermost = !DbTransaction::active() ||
					DbTransaction::level() == 1;
			DbTransaction::afterCommit([ctx, tokenSteps, errors,
						outermost]() {
				destroyOnToken(ctx, tokenSteps,
					outermost ? errors.get() : nullptr);
			});
			TransCommitThrow();
			result.tokenErrors << *errors;
		} else {
			TransCommitThrow();
		}
	} catch (serviceError &err) {
		AuditLog::appendFailure(ctx, action, current.objectType, current.id,
				params.getValues().isEmpty() ?
				AuditParams().set("name", current.name) : params,
				err.code);
		throw;
	} catch (...) {
		AuditLog::appendFailure(ctx, action, current.objectType, current.id,
				params.getValues().isEmpty() ?
				AuditParams().set("name", current.name) : params,
				"internal_error");
		throw;
	}
	restart_timer();
	emit columnsContentChanged();
	return result;
}

void db_base::timerMaintenance()
{
	int youngest = SECS_PER_DAY;
	bool minuteElapsed = false, hourElapsed = false;

	if (!rootItem)
		return;

	if (minuteMarker.age() > SECS_PER_MINUTE) {
		minuteElapsed = true;
		minuteMarker = a1time::now();
	}
	if (hourMarker.age() > SECS_PER_HOUR) {
		hourElapsed = true;
		hourMarker = a1time::now();
	}

	qDebug() << "Maintenance start" << class_name << minuteElapsed
			<< hourElapsed << rootItem->getChildItems().count();

	foreach(pki_base *pki, rootItem->getChildItems()) {
		for (int idx=0; idx < allHeaders.count(); idx++) {
			dbheader *hd = allHeaders[idx];
			if (hd->type != dbheader::hd_asn1time)
				continue;
			a1time t = pki->column_a1time(hd);
			if (t.isUndefined())
				continue;
			int age = t.age();
			if (age < 0)
				age *= -1;
			bool do_emit = false;
			if (age < youngest)
				youngest = age;
			if (!hd->show)
				continue;

			if ((age < SECS_PER_MINUTE *2 || age % SECS_PER_MINUTE < 2))
				do_emit = true;
			if (minuteElapsed && (age % SECS_PER_HOUR < SECS_PER_MINUTE *2))
				do_emit = true;
			if (hourElapsed && (age % SECS_PER_DAY < SECS_PER_HOUR *2))
				do_emit = true;

			if (do_emit) {
				qDebug() << "Date changed for" << pki->getIntName() << ":" << hd->getName() << "Col:" << idx << t.toSortable();
				QModelIndex i;
				i = createIndex(rownumber(pki), idx, pki);
#if (QT_VERSION >= QT_VERSION_CHECK(6, 0, 0))
				emit dataChanged(i, i, QList<int>{Qt::DisplayRole});
#else
				emit dataChanged(i, i, QVector<int>{Qt::DisplayRole});
#endif

			}
		}
	}
	int delay = youngest * 100;
	if (delay < 1000)
		delay = 1000;
	if (delay > SECS_PER_HOUR *1000)
		delay = SECS_PER_HOUR *1000;

	maintenanceTimer.setInterval(delay);
	maintenanceTimer.start();
	qDebug() << "Maintenance end" << class_name << delay << youngest;
}

bool db_base::columnHidden(int col) const
{
	if (!isValidCol(col))
		return true;
	if (Settings["disable_netscape"] &&
	    allHeaders[col]->type == dbheader::hd_v3ext_ns)
		return true;
	return !allHeaders[col]->show;
}

void db_base::columnResetDefaults()
{
	dbheader *hd;
	foreach(hd, allHeaders) {
		hd->reset();
	}
	emit resetHeader();
}

bool db_base::isValidCol(int col) const
{
	return col >= allHeaders.size() || col < 0 ? false : true;
}

QMimeData *db_base::mimeData(const QModelIndexList &indexes) const
{
	/* Dragging items out is an export (BTD-34) */
	ExportSpec spec;
	spec.clipboard = true;
	for (const QModelIndex &idx : indexes) {
		if (idx.column() == 0 && fromIndex(idx))
			spec.items << fromIndex(idx);
	}
	if (spec.items.isEmpty())
		return NULL;
	QString data;
	try {
		/* Qt's model API is const, the audit log is not */
		data = QString::fromUtf8(const_cast<db_base *>(this)->exportItems(
			ServiceContext::localUser(ServiceContext::gui), spec));
	} catch (errorEx &err) {
		XCA_ERROR(err);
		return NULL;
	}

	if (data.isEmpty())
		return NULL;

	QMimeData *mimeData = new QMimeData();
	mimeData->setText(data.toLatin1());
	mimeData->setData(X_XCA_DRAG_DATA, QByteArray());
	return mimeData;
}

void db_base::writeVcalendar(QIODevice &file, QStringList vcal) const
{
	QStringList ics; ics <<
	"BEGIN:VCALENDAR" <<
	"VERSION:2.0" <<
	"PRODID:-//" XCA_TITLE "//" XCA_VERSION "//" <<
	vcal <<
	"END:VCALENDAR";
	file.write(ics.join("\r\n").toUtf8());
}

void db_base::writeItems(const QList<pki_base *> &items,
		const pki_export *xport, QIODevice &file, const Passwd &pass,
		const ExportOptions &opts) const
{
	if (xport->match_all(F_JWK) && items.size() > 1) {
		QJsonArray arr;
		QSet<QString> names;

		foreach(pki_base *pki, items) {
			QJsonObject jwk;
			if (pki) {
				pki->fillJWK(jwk, xport);
				QString name = jwk["kid"].toString();
				for (int i = 1; names.contains(name); i++)
					name = QString("%1 (%2)").arg(jwk["kid"].toString()).arg(i);

				jwk["kid"] = name;
				names.insert(name);
				arr.append(jwk);
			}
		}
		QJsonObject obj { { "keys", arr } };
		QJsonDocument doc(obj);
		file.write(doc.toJson());
	} else {
		foreach(pki_base *pki, items)
			writeItem(pki, xport, file, pass, opts);
	}
}

void db_base::writeItem(pki_base *pki, const pki_export *xport,
			QIODevice &file, const Passwd &, const ExportOptions &) const
{
	if (xport->match_all(F_JWK))
		pki->exportToJWK(file, xport);
}

int db_base::exportFlags(const QList<pki_base *> &items) const
{
	int disabled_flags = 0;
	foreach(pki_base *pki, items)
		disabled_flags |= exportFlags(pki);
	return disabled_flags;
}

void db_base::setSelected(const QVariant &v)
{
	selected = v;
}
