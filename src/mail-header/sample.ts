// Fictitious example message (example.* domains and documentation IP ranges only).
export const SAMPLE_HEADERS = `Received: from VI1PR02MB1234.eurprd02.prod.outlook.com (2603:10a6:803:1::12) by
 AM6PR02MB5678.eurprd02.prod.outlook.com with HTTPS; Thu, 10 Dec 2026 09:14:52 +0000
Received: from DB5PEPF00001234.eurprd02.prod.outlook.com (2603:10a6:20b:2::34)
 by VI1PR02MB1234.eurprd02.prod.outlook.com (2603:10a6:803:1::12) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.8000.10; Thu, 10 Dec 2026 09:14:51 +0000
Received: from mail.example-shop.com (203.0.113.25) by
 DB5PEPF00001234.mail.protection.outlook.com (10.167.8.20) with Microsoft SMTP
 Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.8000.10 via
 Frontend Transport; Thu, 10 Dec 2026 09:14:49 +0000
Received: from app01.internal.example-shop.com (app01 [192.168.10.21])
 by mail.example-shop.com (Postfix) with ESMTP id 4QxYz12345
 for <customer@example.org>; Thu, 10 Dec 2026 10:12:31 +0100 (CET)
Authentication-Results: spf=pass (sender IP is 203.0.113.25)
 smtp.mailfrom=bounce.example-shop.com; dkim=pass (signature was verified)
 header.d=example-shop.com;dmarc=pass action=none
 header.from=example-shop.com;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of bounce.example-shop.com
 designates 203.0.113.25 as permitted sender) receiver=protection.outlook.com;
 client-ip=203.0.113.25; helo=mail.example-shop.com;
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example-shop.com;
 s=mail2026; t=1797070351; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;
 h=From:To:Subject:Date; b=dGVzdHNpZ25hdHVyZQ==
Return-Path: bounce+customer=example.org@bounce.example-shop.com
From: =?UTF-8?Q?Example_Shop_=E2=80=93_Customer_Service?= <service@example-shop.com>
Reply-To: Customer Service <help@example-shop.com>
To: Customer <customer@example.org>
Subject: =?UTF-8?B?WW91ciBvcmRlciBuby4gMTIzNDUgaGFzIHNoaXBwZWQg8J+Tpg==?=
Date: Thu, 10 Dec 2026 10:12:30 +0100
Message-ID: <20261210091230.4QxYz12345@mail.example-shop.com>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="b1_abc"
List-Unsubscribe: <https://example-shop.com/unsubscribe?id=abc>
X-MS-Exchange-Organization-SCL: 1
X-Forefront-Antispam-Report: CIP:203.0.113.25;CTRY:AT;LANG:en;SCL:1;SRV:;IPV:NLI;
 SFV:NSPM;H:mail.example-shop.com;PTR:mail.example-shop.com;CAT:NONE;
 SFS:(13230040)(8096899003);DIR:INB;
X-Microsoft-Antispam: BCL:2;ARA:13230040|8096899003;
`;
