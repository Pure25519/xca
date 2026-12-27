/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */


#include "NewX509.h"
#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QRadioButton>
#include <QMessageBox>
#include <QLineEdit>
#include <QLabel>
#include <QPushButton>
#include <QPixmap>
#include <QPushButton>
#include <QValidator>
#include <QRegularExpression>
#include <QRegularExpressionValidator>
#include <QMap>
#include <QPair>

#include "XcaWarning.h"
#include "NewKey.h"
#include "CertDetail.h"
#include "OidResolver.h"
#include "MainWindow.h"
#include "Help.h"
#include "AutomationId.h"
#include "v3ext.h"
#include "lib/ca_urls.h"
#include "lib/x509name.h"
#include "lib/db_key.h"
#include "lib/db_x509req.h"
#include "lib/db_x509.h"
#include "lib/db_temp.h"
#include "lib/audit.h"
#include "lib/exception.h"
#include "lib/issuance_checks.h"
#include "lib/oid.h"
#include "lib/func.h"
#include "lib/pki_evp.h"

void NewX509::setupExplicitDN(NIDlist my_dn_nid = NIDlist())
{
	NIDlist expl_dn_nid;

	/* Create configured explicit_dn list */
	if (!Settings["explicit_dn"].empty()) {
		foreach(QString dn, Settings["explicit_dn"].split(",")) {
			int nid = OBJ_sn2nid(CCHAR(dn));
			if (!my_dn_nid.contains(nid))
				expl_dn_nid << nid;
		}
	}
	nameEdits = setupExplicitInputs(my_dn_nid + expl_dn_nid,
					dnWidget, description, 2);
}

QList<nameEdit> NewX509::setupExplicitInputs(NIDlist nid_list,
			QWidget *parent, QWidget *old, int columns)
{
	QList<nameEdit> edits;
	QGridLayout *layout = dynamic_cast<QGridLayout *>(parent->layout());
	if (layout) {
		QLayoutItem *child;
		while ((child = layout->takeAt(0))) {
			delete child->widget();
			delete child;
		}
	} else {
		layout = new QGridLayout(parent);
		layout->setAlignment(Qt::AlignTop);
		layout->setSpacing(6);
		layout->setContentsMargins(0, 0, 0, 0);
		layout->setContentsMargins(11, 11, 11, 11);
	}
	int n = 0, col = 0;
	QString idPrefix = parent == attrWidget ? "dlg_newX509_attr" :
						"dlg_newX509_dn";

	foreach(int nid, nid_list) {
		DoubleClickLabel *label;
		QLineEdit *edit;
		QString trans = dn_translations[nid];
		QString ln = OBJ_nid2ln(nid), sn = OBJ_nid2sn(nid);
		label = new DoubleClickLabel(parent);
		if (Settings["translate_dn"] && !trans.isEmpty()) {
			label->setText(trans);
			label->setToolTip(QString("[%1] %2").arg(sn, ln));
			if (sn == ln)
				label->setToolTip(ln);
		} else {
			label->setText(ln);
			label->setToolTip(QString("[%1] %2").arg(sn, trans));
			if (trans == sn)
				label->setToolTip(trans);
		}
		label->setClickText(OBJ_nid2sn(nid));
		connect(label, SIGNAL(doubleClicked(QString)),
		        MainWindow::getResolver(), SLOT(searchOid(QString)));
		edit = new QLineEdit(parent);
		edit->setObjectName(idPrefix + "_" + AutomationId::sanitize(sn));
		edit->setAccessibleName(label->text());
		label->setObjectName(idPrefix + "Label_" + AutomationId::sanitize(sn));
		setupLineEditByNid(nid, edit);
		edits << nameEdit(nid, edit, label);

		layout->addWidget(label, n, col);
		layout->addWidget(edit, n, col +1);
		n++;
		if (n > (nid_list.size()-1)/columns) {
			col += 2;
			n = 0;
		}
		QWidget::setTabOrder(old, edit);
		old = edit;
	}
	return edits;
}

NewX509::NewX509(QWidget *w) : XcaDetail(w)
{
	QStringList keys;
	db_key *keymodel = Database.model<db_key>();
	db_x509req *reqmodel = Database.model<db_x509req>();

	attr_nid << NID_pkcs9_unstructuredName << NID_pkcs9_challengePassword;

	setupUi(this);
	mainwin->helpdlg->register_ctxhelp_button(this, "wizard");

	/* temporary storage for creating temporary X509V3_CTX */
	foreach(int nid, distname_nid)
		keys << QString(OBJ_nid2ln(nid));

	tabnames = QStringList({
		"wizard_src", "wizard_subject", "wizard_extensions",
		"wizard_keyusage", "wizard_netscape", "wizard_advanced",
		"wizard_comment"});
	extDNlist->setKeys(keys);
	extDNlist->setInfoLabel(extDNinfo);
	connect(extDNlist->itemDelegateForColumn(1),
		SIGNAL(setupLineEdit(const QString &, QLineEdit *)),
		       this, SLOT(setupExtDNwidget(const QString &, QLineEdit *)));
	connect(nameCons, SIGNAL(textChanged(const QString &)),
	        this, SLOT(checkNameConstraints(const QString &)));
	connect(subAltName, SIGNAL(textChanged(const QString &)),
	        this, SLOT(checkSubAltName(const QString &)));
	connect(issAltName, SIGNAL(textChanged(const QString &)),
	        this, SLOT(checkIssAltName(const QString &)));
	connect(crlDist, SIGNAL(textChanged(const QString &)),
	        this, SLOT(checkCrlDist(const QString &)));
	connect(authInfAcc, SIGNAL(textChanged(const QString &)),
	        this, SLOT(checkAuthInfAcc(const QString &)));
	if (keymodel)
		connect(keymodel, SIGNAL(keyDone(pki_key*)),
			this, SLOT(newKeyDone(pki_key*)));
	if (reqmodel)
		connect(reqmodel, SIGNAL(pkiChanged(pki_base*)),
			this, SLOT(itemChanged(pki_base*)));

	setWindowTitle(XCA_TITLE);

	for (int i=0; i<tabWidget->count(); i++) {
		tabWidget->widget(i)->setObjectName(tabnames[i]);
		qDebug() << "TAB:" << i << tabWidget->tabText(i);
	}
	setupRequestMerge();

	nsImg->setPixmap(QPixmap(":nsImg"));

	// are there any usable private keys  ?
	newKeyDone(NULL);

	// any PKCS#10 requests to be used ?
	/* a constructor: an error is shown here, the dialog then offers
	 * no request and no issuer (BTD-371) */
	QList<pki_x509req *> requests;
	QList<pki_x509 *> issuers;
	try {
		requests = getAllRequests();
		issuers = getAllIssuers();
	} catch (errorEx &ex) {
		XCA_ERROR(ex);
	}
	if (requests.isEmpty()) {
		fromReqCB->setDisabled(true);
		fromReqCB->setChecked(false);
	} else {
		reqList->insertPkiItems(requests);
	}
	on_fromReqCB_clicked();

	// How about signing certificates ?
	if (issuers.isEmpty()) {
		foreignSignRB->setDisabled(true);
	} else {
		certList->insertPkiItems(issuers);
	}

	// set dates to now and now + 1 year
	validN->setText("1");
	validRange->setCurrentIndex(2);
	on_applyTime_clicked();

	// settings for the templates ....
	tempList->insertPkiItems(getAllTempsAndPredefs());

	// setup Extended keyusage: the short name of each row as its data,
	// so rows for EKUs outside the list can follow (BTD-215)
	foreach(int nid, extkeyuse_nid) {
		QListWidgetItem *it = new QListWidgetItem(OBJ_nid2ln(nid),
							ekeyUsage);
		it->setData(Qt::UserRole, QString(OBJ_nid2sn(nid)));
	}
	if (extkeyuse_builtin)
		ekeyUsage->setToolTip(tr("eku.txt was not found: the built-in list of extended key usages is shown"));

	// init the X509 v3 context
	X509V3_set_ctx(&ext_ctx, NULL , NULL, NULL, NULL, 0);
	X509V3_set_ctx_nodb(&ext_ctx);

	// Setup dnWidget
	setupExplicitDN();

	// Setup Request Attributes
	attrEdits = setupExplicitInputs(attr_nid, attrWidget, reqSubChange, 1);

	// last polish
	on_certList_currentIndexChanged(0);
	certList->setDisabled(true);
	tabWidget->setCurrentIndex(0);
	attrWidget->hide();
	notAfter->setEndDate(true);
	basicPath->setValidator(new QIntValidator(0, 1000, this));

	QMap<int, QWidget*> nidWidget;
	nidWidget[NID_name_constraints] = nameConsLbl;
	nidWidget[NID_subject_alt_name] = sanLbl;
	nidWidget[NID_issuer_alt_name] = ianLbl;
	nidWidget[NID_crl_distribution_points] = crldpLbl;
	nidWidget[NID_info_access] = aiaLbl;
	nidWidget[NID_netscape_base_url] = nsBaseLbl;
	nidWidget[NID_netscape_revocation_url] = nsRevLbl;
	nidWidget[NID_netscape_ca_revocation_url] = nsCaRevLbl;
	nidWidget[NID_netscape_renewal_url] = nsRenewLbl;
	nidWidget[NID_netscape_ca_policy_url] = nsCaPolicyLbl;
	nidWidget[NID_netscape_ssl_server_name] = nsSslServerLbl;
	nidWidget[NID_netscape_comment] = nsCommentLbl;

	nidWidget[NID_basic_constraints] = bcBox;
	nidWidget[NID_key_usage] = kuBox;
	nidWidget[NID_ext_key_usage] = ekuBox;
	nidWidget[NID_netscape_cert_type] = nsCertTypeBox;

	nidWidget[NID_subject_key_identifier] = subKey;
	nidWidget[NID_authority_key_identifier] = authKey;

	foreach(int nid, nidWidget.keys()) {
		QString text = OBJ_nid2ln(nid);
		QString tooltip = dn_translations[nid];
		QWidget *w = nidWidget[nid];
		QString tt = w->toolTip();

		if (Settings["translate_dn"])
			text.swap(tooltip);

		if (!tt.isEmpty())
			tooltip = QString("%1 (%2)").arg(tt).arg(tooltip);

		w->setToolTip(tooltip);

		DoubleClickLabel *l = dynamic_cast<DoubleClickLabel*>(w);
		QGroupBox *g = dynamic_cast<QGroupBox*>(w);
		QCheckBox *c = dynamic_cast<QCheckBox*>(w);
		if (l) {
			l->setText(text);
			l->setClickText(OBJ_nid2sn(nid));
			connect(l, SIGNAL(doubleClicked(QString)),
				MainWindow::getResolver(),
				SLOT(searchOid(QString)));
		} else if (g) {
			g->setTitle(text);
		} else if (c) {
			c->setText(text);
		}
	}

	if (Settings["translate_dn"]) {
		QList<QGroupBox*> gb { distNameBox, keyIdentBox };
		foreach(QGroupBox *g, gb) {
			QString tt = g->toolTip();
			g->setToolTip(g->title());
			g->setTitle(tt);
		}
		QList<QCheckBox*> cbList { bcCritical,kuCritical,ekuCritical };
		foreach(QCheckBox* cb, cbList) {
			cb->setText(tr("Critical"));
		}
	}
	if (Settings["disable_netscape"])
		tabWidget->removeTab(4);
}

void NewX509::setRequest()
{
	reqWidget->hide();
	attrWidget->show();

	signerBox->setEnabled(false);
	timewidget->setEnabled(false);
	capt->setText(tr("Create Certificate signing request"));
	authKey->setEnabled(false);
	image->setPixmap(QPixmap(":csrImg"));
	pt = x509_req;
}

NewX509::~NewX509()
{
	delete ctx_cert;
}

void NewX509::setupExtDNwidget(const QString &s, QLineEdit *l)
{
	setupLineEditByNid(OBJ_txt2nid(CCHAR(s)), l);
}

void NewX509::setupLineEditByNid(int nid, QLineEdit *l)
{
	ASN1_STRING_TABLE *tab = ASN1_STRING_TABLE_get(nid);
	QValidator *validator = NULL;
	QStringList info;

	info << QString("[%1]").arg(OBJ_nid2sn(nid));

	/* the bounds the service enforces (BTD-202), in characters */
	auto [min, max] = x509name::valueBounds(nid);
	if (min > 1)
		info << tr("minimum size: %1").arg(min);
	if (max != -1)
		info << tr("maximum size: %1").arg(max);
	if (tab) {
		if (tab->mask == B_ASN1_PRINTABLESTRING) {
			info << tr("only a-z A-Z 0-9 '()+,-./:=?");
			QRegularExpression rx("[a-zA-Z0-9'()+,-./:=?]+");
			validator = new QRegularExpressionValidator(rx, this);
		} else if (tab->mask == B_ASN1_IA5STRING) {
			info << tr("only 7-bit clean characters");
		}
	}
	l->setToolTip(info.join(" "));
	l->setValidator(validator);
}

void NewX509::getReqAttributes(pki_x509req *req)
{
	foreach(nameEdit e, attrEdits) {
		req->addAttribute(e.nid, e.edit->text());
	}
}

void NewX509::setReqAttributes(pki_x509req *req)
{
	foreach(nameEdit e, attrEdits) {
		e.edit->setText(req->getAttribute(e.nid));
	}
}

/* The tab "Request merge" (BTD-185): what a CSR adds to SAN, key usage
 * and EKU, and the EKUs a CSR may ask for */
void NewX509::setupRequestMerge()
{
	requestMergeTab = new QWidget(this);
	requestMergeTab->setObjectName("requestMerge");
	requestMergeTab->hide();
	QFormLayout *form = new QFormLayout(requestMergeTab);
	QLabel *help = new QLabel(tr(
		"How an extension of a certificate request is combined with "
		"the template's when the request is signed with this template:\n"
		"Legacy: as XCA always did, the request's extensions only with "
		"\"copy extensions\" and only where the template has none.\n"
		"Template: the template's extension; the request's is ignored.\n"
		"Request: the request's extension if it has one, else the "
		"template's. Device requests may ask for more than they need.\n"
		"Merge: the entries of both."), requestMergeTab);
	help->setWordWrap(true);
	form->addRow(help);
	const QList<QPair<ExtensionSpec::requestMerge, QString> > modes {
		{ ExtensionSpec::merge_legacy, tr("Legacy") },
		{ ExtensionSpec::merge_template, tr("Template") },
		{ ExtensionSpec::merge_request, tr("Request") },
		{ ExtensionSpec::merge_union, tr("Merge") },
	};
	struct box {
		QComboBox **member;
		const char *name;
		QString label;
	};
	const QList<box> boxes {
		{ &reqSanMerge, "reqSanMerge", tr("Subject alternative name") },
		{ &reqKuMerge, "reqKuMerge", tr("Key usage") },
		{ &reqEkuMerge, "reqEkuMerge", tr("Extended key usage") },
	};
	for (const box &b : boxes) {
		QComboBox *c = new QComboBox(requestMergeTab);
		c->setObjectName(b.name);
		for (const auto &m : modes)
			c->addItem(m.second, (int)m.first);
		form->addRow(b.label, c);
		*b.member = c;
	}
	ekuAllowed = new QLineEdit(requestMergeTab);
	ekuAllowed->setObjectName("ekuAllowed");
	ekuAllowed->setToolTip(tr("Extended key usages a request may ask for, comma separated: short names, long names or OIDs. Empty: any"));
	form->addRow(tr("Allowed extended key usages"), ekuAllowed);
	ekuDefault = new QLineEdit(requestMergeTab);
	ekuDefault->setObjectName("ekuDefault");
	ekuDefault->setToolTip(tr("Extended key usages for a request that asks for none, comma separated; each must be allowed"));
	form->addRow(tr("Default extended key usages"), ekuDefault);
}

/* Initialize dialog for Template creation */
void NewX509::setTemp(pki_temp *temp, bool create)
{
	description->setText(temp->getIntName());
	capt->setText(tr("Edit XCA template"));
	tabWidget->removeTab(0);
	privKeyBox->setEnabled(false);
	validityBox->setEnabled(false);
	image->setPixmap(QPixmap(":tempImg"));
	pt = tmpl;
	tabWidget->addTab(requestMergeTab, tr("Request merge"));
	fromTemplate(temp);
	comment->setPlainText(temp->getComment());
	if (!create)
		connect_pki(temp);
}

/* Initialize dialog for Certificate creation */
void NewX509::setCert()
{
	capt->setText(tr("Create x509 Certificate"));
	image->setPixmap(QPixmap(":certImg"));
	pt = x509;
}

/* Select a template and apply it */
void NewX509::defineTemplate(pki_temp *temp)
{
	fromTemplate(temp);
	templateChanged(temp);
	pkiSource = transformed;
}

/* Select a Request for signing it */
void NewX509::defineRequest(pki_x509req *req)
{
	fromReqCB->setEnabled(true);
	fromReqCB->setChecked(true);
	reqList->setCurrentPkiItem(req);
	pkiSource = transformed;
	on_fromReqCB_clicked();
}

/* Preset all values from another request to create a similar one */
void NewX509::fromX509super(pki_x509super *cert_or_req, bool applyTemp)
{
	pki_temp *temp = new pki_temp("");
	temp->fromCert(cert_or_req);
	defineTemplate(temp);
	delete temp;

	description->setText(cert_or_req->getIntName());
	pki_key *key = cert_or_req->getRefKey();
	if (key) {
		usedKeysToo->setChecked(true);
		keyList->setCurrentPkiItem(key);
	}
	hashAlgo->setCurrent(cert_or_req->getDigest());

	switch(cert_or_req->getType()) {
	case x509: {
		pki_x509 *cert = (pki_x509*)cert_or_req;
		pki_x509 *signer = cert->getSigner();
		if (signer == cert) {
			foreignSignRB->setChecked(false);
		} else if (signer) {
			defineSigner(signer, applyTemp);
		}
		notBefore->setDate(cert->getNotBefore());
		notAfter->setDate(cert->getNotAfter());
		break;
	}
	case x509_req: {
		pki_x509req *req = (pki_x509req*)cert_or_req;
		setReqAttributes(req);
		break;
	}
	default:
		break;
	}

}

pki_temp *NewX509::caTemplate(pki_x509 *ca) const
{
	QVariant sqlId = ca->getTemplateSqlId();
	if (!sqlId.isValid())
		return NULL;
	return Store.lookupPki<pki_temp>(sqlId);
}

/* Preset the signing certificate */
void NewX509::defineSigner(pki_x509 *defcert, bool applyTemp)
{
	// suggested from: Andrey Brindeew <abr@abr.pp.ru>
	if (defcert && defcert->canSign() ) {
		if (certList->setCurrentPkiItem(defcert) != -1) {
			foreignSignRB->setChecked(true);
			certList->setEnabled(true);
			if (applyTemp &&
			    defcert->getTemplateSqlId().isValid())
			{
				on_applyTemplate_clicked();
			}
		}
	}
}

/* Selects the rows whose name is in names; with deselect, the others
 * are deselected */
static void selectRows(QListWidget *lb, const QStringList &rowNames,
			const QStringList &names, bool deselect = true)
{
	for (int i = 0; i < lb->count() && i < rowNames.size(); i++) {
		if (names.contains(rowNames[i]))
			lb->item(i)->setSelected(true);
		else if (deselect)
			lb->item(i)->setSelected(false);
	}
}

/* The short name of an EKU, or its OID when OpenSSL does not know it */
static QString ekuName(const QString &name)
{
	int nid = OBJ_txt2nid(CCHAR(name));
	return nid != NID_undef ? QString(OBJ_nid2sn(nid)) : name;
}

/* The EKUs of a template replace the selection, as the service path
 * does (BTD-127; upstream XCA only adds). An EKU without a row in the
 * list (missing or old eku.txt, own OID) gets a row marked as coming
 * from the template, selected, so it is shown and kept (BTD-215); the
 * rows of an earlier template go. */
void NewX509::selectEkus(const QStringList &names)
{
	for (int i = ekeyUsage->count() - 1; i >= 0; i--) {
		if (ekeyUsage->item(i)->data(Qt::UserRole + 1).toBool())
			delete ekeyUsage->takeItem(i);
	}
	QStringList wanted;
	for (const QString &n : names)
		wanted << ekuName(n);
	QStringList missing = wanted;
	for (int i = 0; i < ekeyUsage->count(); i++) {
		QListWidgetItem *it = ekeyUsage->item(i);
		QString name = it->data(Qt::UserRole).toString();
		it->setSelected(wanted.contains(name));
		missing.removeAll(name);
	}
	for (const QString &name : missing) {
		int nid = OBJ_txt2nid(CCHAR(name));
		QListWidgetItem *it = new QListWidgetItem(
			tr("%1 (from the template)").arg(nid != NID_undef ?
				QString(OBJ_nid2ln(nid)) : name), ekeyUsage);
		it->setData(Qt::UserRole, name);
		it->setData(Qt::UserRole + 1, true);
		it->setSelected(true);
	}
}

void NewX509::subjectFromTemplate(pki_temp *temp)
{
	if (temp)
		setX509name(temp->getSubject());
}

/* The mapping between the stored template and the extensions is
 * TemplateSpec's (lib/template.h, BTD-35) */
void NewX509::extensionsFromTemplate(pki_temp *temp)
{
	if (!temp)
		return;

	TemplateSpec t = TemplateSpec::fromTemplate(temp);
	const ExtensionSpec &e = t.extensions;
	reqSanMerge->setCurrentIndex(reqSanMerge->findData((int)e.sanMerge));
	reqKuMerge->setCurrentIndex(reqKuMerge->findData((int)e.kuMerge));
	reqEkuMerge->setCurrentIndex(reqEkuMerge->findData((int)e.ekuMerge));
	ekuAllowed->setText(e.ekuAllowed.join(", "));
	ekuDefault->setText(e.ekuDefault.join(", "));

	nameCons->setText(e.nameConstraints);
	subAltName->setText(e.subjectAltName);
	issAltName->setText(e.issuerAltName);
	crlDist->setText(e.crlDistPoints);
	authInfAcc->setText(e.authInfoAccess);
	nsComment->setText(e.nsComment);
	nsBaseUrl->setText(e.nsBaseUrl);
	nsRevocationUrl->setText(e.nsRevocationUrl);
	nsCARevocationUrl->setText(e.nsCARevocationUrl);
	nsRenewalUrl->setText(e.nsRenewalUrl);
	nsCaPolicyUrl->setText(e.nsCaPolicyUrl);
	nsSslServerName->setText(e.nsSslServerName);
	validN->setText(temp->getSetting("validN"));
	basicPath->setText(e.pathLen);

	bcCritical->setChecked(e.basicCritical);
	kuCritical->setChecked(e.keyUsageCritical);
	ekuCritical->setChecked(e.extKeyUsageCritical);
	subKey->setChecked(e.subjectKeyId);
	authKey->setChecked(e.authorityKeyId);
	OCSPstaple->setChecked(e.ocspMustStaple);
	validMidn->setChecked(t.midnight);
	noWellDefinedExpDate->setChecked(t.noWellDefinedExpDate);

	selectRows(nsCertType, TemplateSpec::nsCertTypeNames, e.nsCertType);
	basicCA->setCurrentIndex(e.basicCA == ExtensionSpec::bc_ca ? 1 :
			e.basicCA == ExtensionSpec::bc_not_ca ? 2 : 0);
	selectRows(keyUsage, TemplateSpec::keyUsageNames, e.keyUsage);
	selectEkus(e.extKeyUsage);
	validRange->setCurrentIndex(t.unit);
	nconf_data->document()->setPlainText(e.advanced);

	on_applyTime_clicked();
}

void NewX509::fromTemplate(pki_temp *temp)
{
	subjectFromTemplate(temp);
	extensionsFromTemplate(temp);
}

void NewX509::updateNameComment()
{
	// If we display a template, import all changes to the template
	pki_temp *temp = dynamic_cast<pki_temp*>(pki);
	toTemplate(temp);
}

/* The template dialog's input (BTD-35) */
TemplateSpec NewX509::templateSpec()
{
	TemplateSpec t;

	t.name = description->text();
	t.comment = comment->toPlainText();
	t.subject = getX509name();
	t.extensions = getExtensionSpec();
	t.validity = validN->text().toInt();
	switch (validRange->currentIndex()) {
	case 1: t.unit = TemplateSpec::months; break;
	case 2: t.unit = TemplateSpec::years; break;
	default: t.unit = TemplateSpec::days; break;
	}
	t.midnight = validMidn->isChecked();
	t.noWellDefinedExpDate = noWellDefinedExpDate->isChecked();
	return t;
}

void NewX509::toTemplate(pki_temp *temp)
{
	if (temp)
		templateSpec().toTemplate(temp);
}

void NewX509::on_fromReqCB_clicked()
{
	bool request = fromReqCB->isChecked();
	bool subj_tab_present = tabWidget->widget(1) == tab_1;
	bool subChange = reqSubChange->isChecked();

	if (request && subj_tab_present && !subChange)
		tabWidget->removeTab(1);
	else if ((!request || subChange) && !subj_tab_present)
		tabWidget->insertTab(1, tab_1, tr("Subject"));

	reqList->setEnabled(request);
	copyReqExtCB->setEnabled(request);
	showReqBut->setEnabled(request);
	reqSubChange->setEnabled(request);
	switchHashAlgo();
}

void NewX509::on_reqSubChange_clicked()
{
	if (reqSubChange->isChecked()) {
		pki_x509req *req = getSelectedReq();
		description->setText(req->getIntName());
		setX509name(req->getSubject());
		usedKeysToo->setEnabled(false);
		keyList->setEnabled(false);
		genKeyBut->setEnabled(false);
	}
	on_fromReqCB_clicked();
}

void NewX509::on_keyList_currentIndexChanged(int)
{
	switchHashAlgo();
}

void NewX509::on_reqList_currentIndexChanged(int)
{
	switchHashAlgo();
}

void NewX509::switchHashAlgo()
{
	pki_key *key;
	pki_x509super *sig;

	if (foreignSignRB->isChecked())
		sig = getSelectedSigner();
	else if (fromReqCB->isChecked())
		sig = getSelectedReq();
	else
		sig = NULL;

	key = sig ? sig->getRefKey() : getSelectedKey();

	if (key)
		hashAlgo->setupHashes(key->possibleHashNids());
	else
		hashAlgo->setupAllHashes();
}

void NewX509::on_showReqBut_clicked()
{
	CertDetail::showCert(this, reqList->currentPkiItem());
}

QList<pki_x509req *> NewX509::getAllRequests() const
{
	db_x509req *db = Database.model<db_x509req>();
	return db ? db->getAllRequests() : QList<pki_x509req *>();
}

QList<pki_x509*> NewX509::getAllIssuers() const
{
	db_x509 *db = Database.model<db_x509>();
	return db ? db->getAllIssuers() : QList<pki_x509*>();
}

QList<pki_temp*> NewX509::getAllTempsAndPredefs() const
{
	db_temp *db = Database.model<db_temp>();
	return db ? db->getPredefs() + Store.getAll<pki_temp>()
				: QList<pki_temp*>();
}

QList<pki_key*> NewX509::getAllKeys() const
{
	db_key *db = Database.model<db_key>();
	return db ? db->getAllKeys() : QList<pki_key*>();
}

QList<pki_key*> NewX509::getUnusedKeys() const
{
	db_key *db = Database.model<db_key>();
	return db ? db->getUnusedKeys() : QList<pki_key*>();
}

void NewX509::itemChanged(pki_base* req)
{
	reqList->insertPkiItems(getAllRequests());
	reqList->setCurrentPkiItem(dynamic_cast<pki_x509req*>(req));
}

void NewX509::on_genKeyBut_clicked()
{
	if (!Database.isOpen())
		return;
	QString name = description->text();
	if (name.isEmpty())
		name = getX509name().getMostPopular();

	NewKey *dlg = new NewKey(this, name);
	if (dlg->exec()) {
		db_key *keys = Database.model<db_key>();
		keys->newKey(dlg->getKeyJob(), dlg->keyDesc->text());
	}
	delete dlg;
}

void NewX509::on_certList_currentIndexChanged(int)
{
	a1time snb;
	bool capped;
	pki_x509 *cert = getSelectedSigner();

	switchHashAlgo();

	if (!cert)
		return;

	pki_temp *templ = caTemplate(cert);
	snb = cert->getNotBefore();
	if (snb > notBefore->getDate())
		notBefore->setDate(snb);
	/* a signer with the undefined notAfter caps nothing (BTD-51) */
	a1time end = IssuanceSpec::cappedNotAfter(notAfter->getDate(), cert,
						&capped);
	if (capped)
		notAfter->setDate(end);

	if (templ)
		templateChanged(templ);
}


void NewX509::templateChanged(QString tempname)
{
	int index;
	if (!tempList->isEnabled())
		return;
	if ((index = tempList->findText(tempname)) <0)
		return;

	tempList->setCurrentIndex(index);
}


void NewX509::templateChanged(pki_temp *templ)
{
	tempList->setCurrentPkiItem(templ);
}

pki_temp *NewX509::currentTemplate()
{
	if (!tempList->isEnabled())
		return NULL;
	return tempList->currentPkiItem();
}

void NewX509::selfComment(QString msg)
{
	comment->setPlainText(appendXcaComment(comment->toPlainText(), msg));
}

void NewX509::on_applyTemplate_clicked()
{
	pki_temp *t = currentTemplate();
	if (!t)
		return;
	fromTemplate(t);
	selfComment(tr("Template '%1' applied").arg(t->comboText()));
}

void NewX509::on_applySubject_clicked()
{
	pki_temp *t = currentTemplate();
	subjectFromTemplate(t);
	selfComment(tr("Subject applied from template '%1'")
			.arg(t->comboText()));
}

void NewX509::on_applyExtensions_clicked()
{
	pki_temp *t = currentTemplate();
	extensionsFromTemplate(t);
	selfComment(tr("Extensions applied from template '%1'")
			.arg(t->comboText()));
}

void NewX509::on_foreignSignRB_toggled(bool)
{
	switchHashAlgo();
}

void NewX509::newKeyDone(pki_key *nkey)
{
	allKeys =   getAllKeys();
	unusedKeys = getUnusedKeys();
	on_usedKeysToo_toggled(true);
	if (nkey) {
		selfComment(tr("New key '%1' created")
				.arg(nkey->comboText()));
		keyList->setCurrentPkiItem(nkey);
	} else {
		keyList->setCurrentIndex(0);
	}
}

void NewX509::on_usedKeysToo_toggled(bool)
{
	pki_key *cur = keyList->currentPkiItem();
	keyList->clear();
	keyList->insertPkiItems(usedKeysToo->isChecked() ?
			allKeys : unusedKeys);
	keyList->setCurrentPkiItem(cur);
}

pki_key *NewX509::getSelectedKey()
{
	return keyList->currentPkiItem();
}

pki_x509 *NewX509::getSelectedSigner()
{
	return certList->currentPkiItem();
}

pki_x509req *NewX509::getSelectedReq()
{
	return reqList->currentPkiItem();
}

x509name NewX509::getX509name(int _throw)
{
	x509name x;
	int j, row, nid;

	if (fromReqCB->isChecked() && !reqSubChange->isChecked())
		return getSelectedReq()->getSubject();

	try {
		foreach(nameEdit ne, nameEdits) {
			x.addEntryByNid(ne.nid, ne.edit->text());
		}
		row = extDNlist->rowCount();
		for (j=0; j<row; j++) {
			QStringList l = extDNlist->getRow(j);
			nid = OBJ_txt2nid(CCHAR(l[0]));
			x.addEntryByNid(nid, l[1]);
		}
	} catch (errorEx &err) {
		if (!err.isEmpty()) {
			if (_throw)
				throw err;
			else
				XCA_WARN(err.getString());
		}
	}
	return x;
}

void NewX509::setX509name(const x509name &n)
{
	extDNlist->deleteAllRows();
	foreach(nameEdit ne, nameEdits) {
		ne.edit->setText("");
	}

	if (Settings["adapt_explicit_subj"]) {
		NIDlist mydn;
		for (int i=0; i< n.entryCount(); i++)
			mydn << n.nid(i);
		setupExplicitDN(mydn);
	}
	for (int i=0, j=0; i< n.entryCount(); i++) {
		int nid = n.nid(i);
		bool done = false;
		QStringList sl = n.entryList(i);
		for ( ; j < nameEdits.size(); j++) {
			nameEdit ne(nameEdits[j]);
			if (nid == ne.nid && ne.edit->text().isEmpty()) {
				ne.edit->setText(sl[2]);
				done = true;
				break;
			}
		}
		if (!done) {
			extDNlist->addRow(sl.mid(1, 2));
		}
	}
}

void NewX509::on_applyTime_clicked()
{
	notAfter->setDiff(notBefore, validN->text().toInt(),
				     validRange->currentIndex());
}

void NewX509::setupTmpCtx()
{
	pki_x509 *signcert;
	pki_x509req *req = NULL;
	pki_key *key = NULL;
	a1int serial(1);
	QString errtxt;

	// initially create temporary ctx cert
	delete ctx_cert;
	ctx_cert = new pki_x509();
	ctx_cert->setSubject(getX509name());
	if (fromReqCB->isChecked()) {
		req = getSelectedReq();
		if (req)
			key = req->getRefKey();
	} else {
		key = getSelectedKey();
	}
	if (key)
		ctx_cert->setPubKey(key);
	// Step 2 - select Signing
	if (foreignSignRB->isChecked()) {
		signcert = getSelectedSigner();
		ctx_cert->setIssuer(signcert->getSubject());
	} else {
		signcert = ctx_cert;
		ctx_cert->setIssuer(ctx_cert->getSubject());
	}
	ctx_cert->setSerial(serial);
	ctx_cert->setNotBefore(notBefore->getDate());
	ctx_cert->setNotAfter(notAfter->getDate());
	initCtx(ctx_cert, signcert, req);
}

void NewX509::editV3ext(QLineEdit *le, QString types, int n)
{
	v3ext *dlg;

	dlg = new v3ext(this);
	setupTmpCtx();
	dlg->addInfo(le, types.split(','), n, &ext_ctx);
	dlg->exec();
	delete dlg;
}

void NewX509::on_adv_validate_clicked()
{
	if (!nconf_data->isReadOnly()) {
		/* switch from edit to display mode */
		do_validateExtensions();
	} else {
		/* switch back to edit mode */
		undo_validateExtensions();
	}
}

void NewX509::checkIcon(const QString &text, int nid, QLabel *img)
{
	x509v3ext ext;
	if (text.isEmpty()) {
		img->clear();
		img->setAccessibleName(QString());
		return;
	}
	setupTmpCtx();
	ign_openssl_error();
	ext = lineExt(nid);
	img->setPixmap(ext.isValid() ? QPixmap(":doneIco") : QPixmap(":warnIco"));
	/* the icon state for screen readers and the GUI harness */
	img->setAccessibleName(ext.isValid() ? tr("valid") : tr("invalid"));
}

/* Runs on every key: an input OpenSSL cannot encode throws since
 * BTD-197, which is a warning icon here, not a message box. The
 * validation and the service name the input and the reason. */
x509v3ext NewX509::lineExt(int nid)
{
	try {
		switch (nid) {
		case NID_name_constraints:
			return getNameConstraints();
		case NID_subject_alt_name:
			return getSubAltName();
		case NID_issuer_alt_name:
			return getIssAltName();
		case NID_crl_distribution_points:
			return getCrlDist();
		case NID_info_access:
			return getAuthInfAcc();
		}
	} catch (errorEx &) {
		ign_openssl_error();
	}
	return x509v3ext();
}

void NewX509::checkNameConstraints(const QString & text)
{
	checkIcon(text, NID_name_constraints, nameConsIco);
}

void NewX509::checkSubAltName(const QString & text)
{
	checkIcon(text, NID_subject_alt_name, subAltIco);
}

void NewX509::checkIssAltName(const QString & text)
{
	checkIcon(text, NID_issuer_alt_name, issAltIco);
}

void NewX509::checkCrlDist(const QString & text)
{
	checkIcon(text, NID_crl_distribution_points, crlDistIco);
}

void NewX509::checkAuthInfAcc(const QString & text)
{
	checkIcon(text, NID_info_access, authInfAccIco);
}

enum NewX509::extension_error NewX509::do_validateExtensions()
{
	QString result;
	extension_error ret;

	if (!nconf_data->isReadOnly()) {
		v3ext_backup = nconf_data->toPlainText();
	}
	ret = validateExtensions(result);
	nconf_data->document()->setHtml(result);
	nconf_data->setReadOnly(true);
	adv_validate->setText(tr("Edit"));
	return ret;
}

void NewX509::undo_validateExtensions()
{
	if (nconf_data->isReadOnly()) {
		nconf_data->document()->setPlainText(v3ext_backup);
	}
	nconf_data->setReadOnly(false);
	adv_validate->setText(tr("Validate"));
}

enum NewX509::extension_error NewX509::validateExtensions(QString &result)
{
	enum extension_error ee = ee_none;
	QStringList errors;
	extList el, el_all, req_el;
	ign_openssl_error();
	setupTmpCtx();

	try {
		el = getGuiExt();
		if (!Settings["disable_netscape"])
			el += getNetscapeExt();
		el.delInvalid();
	} catch (errorEx &err) {
		errors += err.getString();
		el.clear();
	}
	if (el.size() > 0) {
		result += "<h2><center>";
		result += tr("Other Tabs") + "</center></h2><p>\n";
		result += el.getHtml("<br>");
	}
	setupTmpCtx();
	el_all += el;
	try {
		el = getAdvanced();
	} catch (errorEx &err) {
		errors += err.getString();
		el.clear();
	}
	el_all += el;
	if (el.size() > 0) {
		if (!result.isEmpty())
			result += "\n<hr>\n";
		result += "<h2><center>";
		result += tr("Advanced Tab") + "</center></h2><p>\n";
		result += el.getHtml("<br>");
	}
	/* the URLs of the CA, as db_x509::issue() adds them (BTD-354) */
	QList<int> fromCa;
	pki_x509 *urlSigner = pt == x509 && foreignSignRB->isChecked() ?
				getSelectedSigner() : nullptr;
	/* another certificate of the signer itself is self-signed */
	if (urlSigner && EVP_PKEY_eq(X509_get0_pubkey(ctx_cert->getCert()),
			X509_get0_pubkey(urlSigner->getCert())) == 1 &&
	    X509_NAME_cmp(X509_get_subject_name(ctx_cert->getCert()),
			X509_get_subject_name(urlSigner->getCert())) == 0)
		urlSigner = nullptr;
	/* a request whose key is not in the database has none here */
	ign_openssl_error();
	if (urlSigner) {
		extList added;
		try {
			CaUrls urls = CaUrls::of(urlSigner);
			CaUrlNotes notes;
			pki_x509 probe;
			for (const x509v3ext &e : el_all)
				probe.addV3ext(e);
			fromCa = urls.notFromRequest();
			urls.apply(&probe, false, notes);
			for (const x509v3ext &e : probe.getV3ext())
				if (el_all.idxByNid(e.nid()) < 0)
					added << e;
		} catch (errorEx &err) {
			errors += err.getString();
		}
		el_all += added;
		if (added.size() > 0) {
			if (!result.isEmpty())
				result += "\n<hr>\n";
			result += "<h2><center>";
			result += tr("From the CA") + "</center></h2><p>\n";
			result += added.getHtml("<br>");
		}
	}
	if (errors.size()) {
		if (!result.isEmpty())
			result += "\n<hr>\n";
		result += "<h2><center>";
		result += tr("Errors") + "</center></h2><p><ul><li>\n";
		result += errors.join("</li><li>\n");
		result += "</li></ul>";
		ee = ee_invaldup;
	}
	el.clear();
	setupTmpCtx();
	if (fromReqCB->isChecked() && copyReqExtCB->isChecked()) {
		/* SAN, key usage and EKU with a merge mode other than legacy
		 * are not copied: the issuance merges them into one instance
		 * (BTD-54), so they are no duplicates (BTD-185) */
		QList<int> merged;
		const QList<QPair<int, QComboBox *> > modes {
			{ NID_subject_alt_name, reqSanMerge },
			{ NID_key_usage, reqKuMerge },
			{ NID_ext_key_usage, reqEkuMerge },
		};
		for (const auto &m : modes) {
			if (m.second->currentData().toInt() !=
			    ExtensionSpec::merge_legacy)
				merged << m.first;
		}
		req_el = getSelectedReq()->getV3ext();
		QStringList dropped;
		for (int i=0; i<req_el.count(); i++) {
			if (fromCa.contains(req_el[i].nid())) {
				dropped << req_el[i].getObject();
				continue;
			}
			if (merged.contains(req_el[i].nid()))
				continue;
			if (ctx_cert && ctx_cert->addV3ext(req_el[i], true))
				el += req_el[i];
		}
		if (!dropped.isEmpty()) {
			if (!result.isEmpty())
				result += "\n<hr>\n";
			result += tr("Not taken from the request, the CA decides: %1")
				.arg(dropped.join(", ").toHtmlEscaped());
		}
	}
	el_all += el;
	if (el.size() > 0) {
		if (!result.isEmpty())
			result += "\n<hr>\n";
		result += "<h2><center>";
		result += tr("From PKCS#10 request") +"</center></h2><p>\n";
		result += el.getHtml("<br>");
	}
	el = getExtDuplicates(el_all);
	if (el.size() > 0) {
		QString errtxt;
		ee = ee_invaldup;
		errtxt = QString("<h2><center>"
					"<font color=\"red\">%1:</font> %2:"
				"</center></h2><p><ul>\n")
			.arg(tr("Error")).arg(tr("duplicate extensions"));
		for(int i = 0; i< el.size(); i++) {
			errtxt += "<li>" +el[i].getObject() +"</li>\n";
		}
		errtxt += "</ul>\n<hr>\n";
		result = errtxt + result;
	}
	QString lineext;
	if (!nameCons->text().isEmpty() &&
	    !lineExt(NID_name_constraints).isValid())
		lineext += tr("The Name Constraints are invalid") + "<br>\n";
	if (!subAltName->text().isEmpty() &&
	    !lineExt(NID_subject_alt_name).isValid())
		lineext += tr("The Subject Alternative Name is invalid") + "<br>\n";
	if (!issAltName->text().isEmpty() &&
	    !lineExt(NID_issuer_alt_name).isValid())
		lineext += tr("The Issuer Alternative Name is invalid") + "<br>\n";
	if (!crlDist->text().isEmpty() &&
	    !lineExt(NID_crl_distribution_points).isValid())
		lineext += tr("The CRL Distribution Point is invalid") + "<br>\n";
	if (!authInfAcc->text().isEmpty() && !lineExt(NID_info_access).isValid())
		lineext += tr("The Authority Information Access is invalid") + "<br>\n";
	if (!lineext.isEmpty()) {
		if (!result.isEmpty())
			result += "\n<hr>\n";
		result += lineext;
		ee = ee_inval;
	}
	if (ee == ee_none && el_all.size() == 0 && pt == x509)
		ee = ee_empty;

	ign_openssl_error();
	return ee;
}

void NewX509::on_editNameCons_clicked()
{
	QStringList permut;
	for (const QString &group : QStringList { "permitted", "excluded" }) {
		for(const QString &type : QStringList { "URI", "email", "RID", "DNS", "IP", "UPN", "othername" }) {
			permut << QString("%1;%2").arg(group).arg(type);
		}
	}
	editV3ext(nameCons, permut.join(","), NID_name_constraints);
}

void NewX509::on_editSubAlt_clicked()
{
	QString s = "URI,email,RID,DNS,IP,UPN,otherName";
	editV3ext(subAltName, s, NID_subject_alt_name);
}

void NewX509::on_editIssAlt_clicked()
{
	QString s = "URI,email,RID,DNS,IP,UPN,otherName,issuer";
	editV3ext(issAltName, s, NID_issuer_alt_name);
}

void NewX509::on_editCrlDist_clicked()
{
	editV3ext(crlDist, "URI", NID_crl_distribution_points);
}

void NewX509::on_editAuthInfAcc_clicked()
{
	QStringList permut, groups { "OCSP", "caIssuers" },
			types{ "URI", "email", "RID", "DNS", "IP" };
	foreach(QString group, groups) {
		foreach(QString type, types) {
			permut << QString("%1;%2").arg(group).arg(type);
		}
	}
	editV3ext(authInfAcc, permut.join(","), NID_info_access);
}

void NewX509::on_tabWidget_currentChanged(int tab)
{
	QString tab_name = tabWidget->widget(tab)->objectName();
	if (tab_name == tabnames[5])
		do_validateExtensions();
	buttonBox->setProperty("help_ctx", QVariant(tab_name));
}

QString NewX509::mandatoryDnRemain()
{
	QStringList remain, dnl = QString(Settings["mandatory_dn"]).split(",");
	x509name n;
	int i;

	if (QString(Settings["mandatory_dn"]).isEmpty())
		return QString();

	n = getX509name();

	for (i=0; i< n.entryCount(); i++) {
		int j = dnl.indexOf(QString(OBJ_nid2sn(n.nid(i))));
		if (j>=0)
			dnl.removeAt(j);
	}
	if (dnl.size() == 0)
		return QString();

	foreach(QString x, dnl)
		remain << QString(OBJ_sn2ln(x.toLatin1()));
	return QString("'%1'").arg(remain.join("','"));
}

void NewX509::gotoTab(int tab)
{
	for (int i=0; i<tabWidget->count(); i++) {
		if (tabWidget->widget(i)->objectName() == tabnames[tab]) {
			tabWidget->setCurrentIndex(i);
			break;
		}
	}
}

enum pki_source NewX509::getPkiSource() const
{
	return pkiSource;
}

void NewX509::accept()
{
	x509name xn;
	on_tabWidget_currentChanged(0);
	try {
		xn = getX509name(1);
	} catch (errorEx &err) {
		gotoTab(1);
		xcaWarningBox msg(this, err.getString());
		msg.addButton(QMessageBox::Ok);
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		if (msg.exec() == QMessageBox::Close) {
			reject();
		}
		return;
	}
	if (fromReqCB->isChecked() && !getSelectedReq()->verify()) {
		gotoTab(0);
		xcaWarningBox msg(this,
			tr("The verification of the Certificate request failed.\nThe rollout should be aborted."));
		msg.addButton(QMessageBox::Ok, tr("Continue anyway"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		if (msg.exec() == QMessageBox::Close) {
			reject();
		}
	}
	if (description->text().isEmpty() && !fromReqCB->isChecked()) {
		QString cn = getX509name().getMostPopular();
		if (cn.isEmpty()) {
			gotoTab(1);
			xcaWarningBox msg(this,
				tr("The internal name and the common name are empty.\nPlease set at least the internal name."));
			msg.addButton(QMessageBox::Ok, tr("Edit name"));
			msg.addButton(QMessageBox::Close, tr("Abort rollout"));
			if (msg.exec() == QMessageBox::Close) {
				reject();
			}
			return;
		} else {
			description->setText(cn);
		}
	}
	if (keyList->count() == 0 && keyList->isEnabled() &&
				!fromReqCB->isChecked())
	{
		gotoTab(1);
		xcaWarningBox msg(this,
			tr("There is no Key selected for signing."));
		msg.addButton(QMessageBox::Ok, tr("Select key"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		if (msg.exec() == QMessageBox::Close) {
			reject();
		}
		return;
	}
	QString unsetDN;
	if (pt != tmpl)
		unsetDN = mandatoryDnRemain();
	if (!unsetDN.isEmpty()) {
		gotoTab(1);
		QString text = tr("The following distinguished name entries are empty:\n%1\nthough you have declared them as mandatory in the options menu.").arg(unsetDN);
		xcaWarningBox msg(this, text);
		msg.addButton(QMessageBox::Ok, tr("Edit subject"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		msg.addButton(QMessageBox::Apply, tr("Continue rollout"));
		switch (msg.exec())
		{
			case QMessageBox::Ok:
			case QMessageBox::Cancel:
				return;
			case QMessageBox::Close:
				reject();
				return;
			case QMessageBox::Apply:
				break;
		}
	}
	pki_key *signkey = NULL;
	pki_x509 *signer = NULL;
	if (foreignSignRB->isChecked()) {
		signer = getSelectedSigner();
		if (signer)
			signkey = signer->getRefKey();
	} else if (fromReqCB->isChecked()) {
		pki_x509req *req = getSelectedReq();
		if (req)
			signkey = req->getRefKey();
	} else {
		signkey = getSelectedKey();
	}
	if ((!signkey || signkey->isPubKey()) && pt != tmpl) {
		QString txt;
		gotoTab(signer ? 0 : 1);
		xcaWarningBox msg(this,
			tr("The key you selected for signing is not a private one."));
		txt = signer ? tr("Select other signer"):tr("Select other key");
		msg.addButton(QMessageBox::Ok, txt);
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		if (msg.exec() == QMessageBox::Close) {
			reject();
		}
		return;
	}
	if (hashAlgo->count() > 0 && hashAlgo->current().isInsecure()) {
		gotoTab(0);
		xcaWarningBox msg(this, tr("The currently selected hash algorithm '%1' is insecure and should not be used.").arg(hashAlgo->current().name()));
		msg.addButton(QMessageBox::Ok, tr("Select other algorithm"));
		/* a certificate is never signed with it (BTD-55); the
		 * service would refuse after the dialog closed */
		if (pt != x509)
			msg.addButton(QMessageBox::Yes, tr("Use algorithm anyway"));
		if (msg.exec() == QMessageBox::Ok || pt == x509)
			return;
	}
	if (signer && notBefore->getDate() < signer->getNotBefore()) {
		gotoTab(2);
		/* the issuer check refuses it (issuer_not_yet_valid,
		 * BTD-55): edit or adjust, no way to continue as is */
		QString text = tr("The certificate would be valid earlier than the signer. Adjust the start date or edit the dates.");
		xcaWarningBox msg(this, text);
		msg.addButton(QMessageBox::Ok, tr("Edit dates"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		msg.addButton(QMessageBox::Yes, tr("Adjust date and continue"));
		switch (msg.exec())
		{
			case QMessageBox::Yes:
				notBefore->setDate(signer->getNotBefore());
				break;
			case QMessageBox::Close:
				reject();
				return;
			default:
				return;
		}
	}
	/* The issuance caps the end date at the signer chain (BTD-51),
	 * also an undefined one: say so before */
	a1time requestedEnd = notAfter->getDate();
	if (noWellDefinedExpDate->isChecked())
		requestedEnd.setUndefined();
	bool capped = false;
	a1time cappedEnd = IssuanceSpec::cappedNotAfter(requestedEnd, signer,
							&capped);
	if (capped && cappedEnd <= notBefore->getDate()) {
		gotoTab(2);
		xcaWarningBox msg(this, tr("The signer's validity ends on %1, not after the start of the certificate on %2. The certificate cannot be issued below this signer.")
			.arg(cappedEnd.toPrettyGMT())
			.arg(notBefore->getDate().toPrettyGMT()));
		msg.addButton(QMessageBox::Ok, tr("Edit dates"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		if (msg.exec() == QMessageBox::Close)
			reject();
		return;
	}
	if (capped) {
		gotoTab(2);
		QString text = tr("The certificate will be longer valid than the signer. This is probably not what you want.");
		xcaWarningBox msg(this, text);
		msg.addButton(QMessageBox::Ok, tr("Edit dates"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		/* no "Continue rollout": the issuance caps the end at the
		 * issuer chain anyway (BTD-51), so it would promise an
		 * uncapped certificate that is never issued (BTD-107) */
		msg.addButton(QMessageBox::Yes, tr("Adjust date and continue"));
		switch (msg.exec())
		{
			case QMessageBox::Ok:
			case QMessageBox::Cancel:
				return;
			case QMessageBox::Close:
				reject();
				return;
			case QMessageBox::Yes:
				noWellDefinedExpDate->setChecked(false);
				notAfter->setDate(cappedEnd);
		}
	}
	if (validityBox->isEnabled() &&
	    notBefore->getDate() > notAfter->getDate()) {
		gotoTab(2);
		QString text = tr("The certificate will be out of date before it becomes valid. You most probably mixed up both dates.");
		xcaWarningBox msg(this, text);
		msg.addButton(QMessageBox::Ok, tr("Edit dates"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		msg.addButton(QMessageBox::Apply, tr("Continue rollout"));
		switch (msg.exec())
		{
			case QMessageBox::Ok:
			case QMessageBox::Cancel:
				return;
			case QMessageBox::Close:
				reject();
				return;
			case QMessageBox::Apply:
				break;
		}
	}
	enum extension_error ee = do_validateExtensions();
	if (ee != ee_none) {
		QString text;
		switch (ee) {
		case ee_invaldup:
			text = tr("The certificate contains invalid or duplicate extensions. Check the validation on the advanced tab.");
			gotoTab(5);
			break;
		case ee_empty:
			text = tr("The certificate contains no extensions. You may apply the extensions of one of the templates to define the purpose of the certificate.");
			gotoTab(0);
			break;
		case ee_inval:
			text = tr("The certificate contains invalid extensions.");
			gotoTab(2);
			break;
		case ee_none:
			break;
		}
		xcaWarningBox msg(this, text);
		msg.addButton(QMessageBox::Ok, tr("Edit extensions"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		msg.addButton(QMessageBox::Apply, tr("Continue rollout"));
		switch (msg.exec())
		{
			case QMessageBox::Ok:
			case QMessageBox::Cancel:
				return;
			case QMessageBox::Close:
				reject();
				return;
			case QMessageBox::Apply:
				break;
		}
	}
	QString cn = xn.getEntryByNid(NID_commonName);
	QStringList san = subAltName->text().split(QRegularExpression(" *, *"));
	if (cn.isEmpty() && san.contains("DNS:copycn") && pt != tmpl) {
		gotoTab(2);
		xcaWarningBox msg(this, tr("The subject alternative name shall contain a copy of the common name. However, the common name is empty."));
		msg.addButton(QMessageBox::Ok, tr("Edit extensions"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		msg.addButton(QMessageBox::Apply, tr("Continue rollout"));
		switch (msg.exec())
		{
			case QMessageBox::Ok:
			case QMessageBox::Cancel:
				return;
			case QMessageBox::Close:
				reject();
				return;
			case QMessageBox::Apply:
				break;
		}
	}
	if (foreignSignRB->isChecked()) {
		setupTmpCtx();
		// Update SAN and BC of ctx_cert
		getBasicConstraints();
		/* an invalid SAN is left out here; the service refuses it */
		lineExt(NID_subject_alt_name);
		for (pki_x509 *crt = getSelectedSigner(), *oldcrt = nullptr;
			crt && crt != oldcrt;
			oldcrt = crt, crt = crt->getSigner())
		{
			int rc = ctx_cert->name_constraint_check(crt);
			qDebug() << ctx_cert->getIntName() << "Issuer"
			         << crt->getIntName()<< get_ossl_verify_error(rc);
			if (rc == X509_V_OK)
				continue;
			gotoTab(2);
			xcaWarningBox msg(this, tr("A name constraint of the issuer '%1' is violated: %2")
				.arg(crt->getIntName()).arg(get_ossl_verify_error(rc)));
			msg.setInformativeText(crt->getExtByNid(NID_name_constraints).getValue());
			msg.addButton(QMessageBox::Ok, tr("Edit extensions"));
			msg.addButton(QMessageBox::Close, tr("Abort rollout"));
			msg.addButton(QMessageBox::Apply, tr("Continue rollout"));
			switch (msg.exec())
			{
				case QMessageBox::Ok:
				case QMessageBox::Cancel:
					return;
				case QMessageBox::Close:
					reject();
					return;
				case QMessageBox::Apply:
					break;
			}
		}
	}
	/* the checks the issuance runs, while the input is still here */
	if (pt == x509 && !keyUsageFitsKey())
		return;
	/* BTD-212: issue here and close only on success, so a refusal of
	 * the service (key usage, extensions, policies, names) keeps every
	 * input; without a selection nothing is issued, as before */
	IssuanceSpec spec = pt == x509 && certModel ? getIssuanceSpec() :
				IssuanceSpec();
	if (pt == x509 && certModel && (spec.request || spec.key) &&
	    (!foreignSignRB->isChecked() || spec.signer)) {
		try {
			issuedCert = certModel->newCert(ServiceContext::localUser(
					ServiceContext::gui), spec);
		} catch (errorEx &err) {
			xcaWarningBox msg(this, tr("The certificate cannot be issued: %1")
				.arg(err.getString()));
			msg.addButton(QMessageBox::Ok, tr("Edit"));
			msg.addButton(QMessageBox::Close, tr("Abort rollout"));
			if (msg.exec() == QMessageBox::Close)
				reject();
			return;
		}
	} else if (pt == tmpl) {
		/* the check db_temp runs when the template is stored, here
		 * so the dialog stays open with its error (BTD-185) */
		try {
			getExtensionSpec().checkEkuNames();
		} catch (serviceError &err) {
			tabWidget->setCurrentWidget(requestMergeTab);
			xcaWarningBox msg(this, tr("The template cannot be saved: %1")
				.arg(err.getString()));
			msg.addButton(QMessageBox::Ok, tr("Edit"));
			msg.exec();
			return;
		}
	} else if (pt == x509) {
		try {
			AuditParams params;
			IssuanceChecks::preflight(getIssuanceSpec(), params);
		} catch (serviceError &err) {
			xcaWarningBox msg(this, tr("The certificate cannot be issued: %1")
				.arg(err.getString()));
			msg.addButton(QMessageBox::Ok, tr("Edit"));
			msg.exec();
			return;
		}
	}
	XcaDetail::accept();
}

/* Key usage by key type (BTD-195, BTD-203): bits the subject key cannot
 * use are never stripped silently. The dialog shows the error of the
 * service check and offers to remove them; the audit entry of the
 * issuance names the removed bits (ku_removed). Without the click the
 * dialog stays open. Bits a CSR adds through the merge modes are checked
 * when the certificate is built. */
bool NewX509::keyUsageFitsKey()
{
	IssuanceSpec spec = getIssuanceSpec();
	pki_key *requestKey = spec.request ? spec.request->getPubKey() : nullptr;
	pki_key *key = spec.request ? requestKey : spec.key;
	QStringList unfit;
	QString error;
	if (key) {
		unfit = IssuanceChecks::keyUsageUnfit(key->getPubKey(),
				spec.extensions.keyUsage);
		try {
			IssuanceChecks::keyUsageFits(key->getPubKey(),
				spec.extensions.keyUsage, spec.templateName.isEmpty() ?
				tr("key usage of the certificate") :
				tr("template '%1'").arg(spec.templateName));
		} catch (serviceError &err) {
			error = err.getString();
		}
	}
	delete requestKey;
	if (unfit.isEmpty())
		return true;
	xcaWarningBox msg(this, tr("The certificate cannot be issued: %1")
		.arg(error));
	msg.setInformativeText(tr("Removing the bits %1 issues the certificate without them; the audit log records the removal.")
		.arg(unfit.join(", ")));
	msg.addButton(QMessageBox::Ok, tr("Edit"));
	msg.addButton(QMessageBox::Apply, tr("Remove unfitting key usage bits"));
	if (msg.exec() != QMessageBox::Apply)
		return false;
	for (int i = 0; i < keyUsage->count() &&
			i < TemplateSpec::keyUsageNames.size(); i++) {
		if (unfit.contains(TemplateSpec::keyUsageNames[i]))
			keyUsage->item(i)->setSelected(false);
	}
	for (const QString &bit : unfit) {
		if (!keyUsageRemoved.contains(bit))
			keyUsageRemoved << bit;
	}
	return true;
}

void NewX509::showTemp(QWidget *parent, pki_temp *x)
{
	if (!x)
		return;
	NewX509 *dlg = new NewX509(parent);
	dlg->setTemp(x);
	dlg->exec();
	delete dlg;
}
