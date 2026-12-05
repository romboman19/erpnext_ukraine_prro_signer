"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const asn1 = require("asn1.js");
const jk = require("jkurwa");
const dstu7564 = require("dstu7564");
const dstu7624 = require("dstu7624");
const { sign, unwrap, hashFor, kupynaKdf } = require("../signer");

const DATA_DIR = path.join(__dirname, "..", "node_modules", "jkurwa", "test", "data");
const read = (name) => fs.readFileSync(path.join(DATA_DIR, name));
const key = read("PRIV1.cer");
const cert = read("SELF_SIGNED1.cer");
const payload = Buffer.from("<CHECK><TEST>ПРРО тестовий чек</TEST></CHECK>", "utf-8");
const TEST_TIME = 1641111111;
const hex = (s) => Buffer.from(s, "hex");

test("Kupyna-256 matches the DSTU 7564:2014 reference example", () => {
	const message = Buffer.from([...Array(64).keys()]);
	assert.equal(
		dstu7564.computeHash(32, message).toString("hex"),
		"08f4ee6f1be6903b324c4e27990cb24ef69dd58dbe84813ee0a52f6631239875"
	);
});

test("Dstu7564mac-256 KDF matches the reference vector", () => {
	const salt = hex("7b435919fec0c63d1e03f7ac21c8d62a20287a0b0c2d64f2e1bd87b0b9c1b7f7");
	assert.equal(
		kupynaKdf("12345", salt, 10000).toString("hex"),
		"84c90a0d0e380e4261462b3def89d05fa6fad25697a2bd6dc45e1c749868d9a8"
	);
	// пароль довший за 32 байти обрізається
	assert.deepEqual(kupynaKdf("x".repeat(40), salt, 2), kupynaKdf("x".repeat(32), salt, 2));
});

test("real CZO signature made with Kupyna verifies", async () => {
	const info = await unwrap(read("test-kupyna-czo.p7s"));
	assert.equal(info.pipe[0].signed, true);
	assert.equal(Buffer.from(info.content).toString(), "Test\r\n");
});

test("hash is chosen from the certificate: Kupyna for DSTU 7564 CAs, GOST otherwise", () => {
	const czo = new jk.models.Message(read("test-kupyna-czo.p7s")).wrap.content.certificate[0];
	assert.equal(hashFor(new jk.Certificate(czo)), "Dstu7564-256");
	assert.equal(hashFor(jk.Certificate.from_asn1(cert)), "Gost34311");
	assert.equal(hashFor(null), "Gost34311");
});

function digestOid(signatureBase64) {
	const signedData = new jk.models.Message(Buffer.from(signatureBase64, "base64")).wrap.content;
	return signedData.signerInfos[0].digestAlgorithm.algorithm;
}

test("signs with Kupyna and the CMS verifies", async () => {
	const result = await sign(key, null, payload, {
		detached: false,
		certBuffer: cert,
		time: TEST_TIME,
		tsp: false,
		hash: "Dstu7564-256",
	});
	assert.equal(digestOid(result.signature), "Dstu7564-256");
	const info = await unwrap(result.signature);
	assert.deepEqual(Buffer.from(info.content), payload);
});

test("GOST key keeps signing with GOST 34.311 by default", async () => {
	const result = await sign(key, null, payload, { detached: false, certBuffer: cert, time: TEST_TIME, tsp: false });
	assert.equal(digestOid(result.signature), "Gost34311");
});

// Контейнер нового формату: PBES2 = PBKDF2(KMAC Купини) + Калина-CBC-256.
const OIDS = {
	PBES2: [1, 2, 840, 113549, 1, 5, 13],
	PBKDF2: [1, 2, 840, 113549, 1, 5, 12],
	KMAC: [1, 2, 804, 2, 1, 1, 1, 1, 2, 2, 4],
	KALYNA_CBC: [1, 2, 804, 2, 1, 1, 1, 1, 1, 3, 5, 2],
};
const KalynaStore = asn1.define("KalynaStore", function () {
	this.seq().obj(
		this.key("alg").seq().obj(
			this.key("id").objid(),
			this.key("params").seq().obj(
				this.key("kdf").seq().obj(
					this.key("id").objid(),
					this.key("params").seq().obj(
						this.key("salt").octstr(),
						this.key("cycles").int(),
						this.key("hash").seq().obj(this.key("id").objid(), this.key("params").null_())
					)
				),
				this.key("enc").seq().obj(
					this.key("id").objid(),
					this.key("params").seq().obj(this.key("iv").octstr())
				)
			)
		),
		this.key("body").octstr()
	);
});

function kalynaContainer(der, password) {
	const salt = crypto.randomBytes(32);
	const iv = crypto.randomBytes(32);
	const iters = 2000;
	const padded = Buffer.concat([der, Buffer.from([0x80]), Buffer.alloc(31 - (der.length % 32))]);
	const body = dstu7624.cbcEncrypt(kupynaKdf(password, salt, iters), iv, padded);
	return KalynaStore.encode(
		{
			alg: {
				id: OIDS.PBES2,
				params: {
					kdf: { id: OIDS.PBKDF2, params: { salt, cycles: iters, hash: { id: OIDS.KMAC, params: null } } },
					enc: { id: OIDS.KALYNA_CBC, params: { iv } },
				},
			},
			body,
		},
		"der"
	);
}

test("key in a Kalyna-encrypted container loads and signs", async () => {
	const container = kalynaContainer(key, "test-пароль");
	const result = await sign(container, "test-пароль", payload, {
		detached: false,
		certBuffer: cert,
		time: TEST_TIME,
		tsp: false,
	});
	const info = await unwrap(result.signature);
	assert.deepEqual(Buffer.from(info.content), payload);

	await assert.rejects(
		() => sign(container, "wrong", payload, { detached: false, certBuffer: cert, time: TEST_TIME, tsp: false }),
		/контейнер/
	);
});
