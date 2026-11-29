<?php

declare(strict_types=1);

namespace altay\dtls\tests;

use altay\dtls\Certificate;
use altay\dtls\Connection;
use altay\dtls\Protocol;
use altay\dtls\Record;
use PHPUnit\Framework\TestCase;

/**
 * Records that carry no proof of where they come from: sent in the clear, or made up. A datagram
 * only needs the right source address to get here, so none of them may end or steer a connection.
 */
final class UnauthenticatedRecordTest extends TestCase{

	/** @var string[] */
	private array $toServer = [];

	/** @var string[] */
	private array $toClient = [];

	/** @var string[] */
	private array $fromClient = [];

	/** @var string[] */
	private array $fromServer = [];

	private Connection $client;
	private Connection $server;

	protected function setUp() : void{
		$this->toServer = [];
		$this->toClient = [];
		$this->fromClient = [];
		$this->fromServer = [];

		$this->client = Connection::client(Certificate::generate(), function(string $datagram) : void{
			$this->toServer[] = $datagram;
		});
		$this->server = Connection::server(Certificate::generate(), function(string $datagram) : void{
			$this->toClient[] = $datagram;
		});
		$this->client->onApplicationData(function(string $data) : void{
			$this->fromServer[] = $data;
		});
		$this->server->onApplicationData(function(string $data) : void{
			$this->fromClient[] = $data;
		});
	}

	public function testAlertInTheClearIsIgnoredOnceEstablished() : void{
		$this->establish();

		foreach([$this->server, $this->client] as $end){
			$end->handle(self::record(Protocol::CONTENT_ALERT, 0, 99, chr(Protocol::ALERT_LEVEL_FATAL) . chr(Protocol::ALERT_HANDSHAKE_FAILURE)));
			$end->handle(self::record(Protocol::CONTENT_ALERT, 0, 100, chr(Protocol::ALERT_LEVEL_WARNING) . chr(Protocol::ALERT_CLOSE_NOTIFY)));
		}

		self::assertSame([], $this->toClient, "the server answered a record nobody signed");
		self::assertSame([], $this->toServer, "the client answered a record nobody signed");
		$this->assertDataStillFlows();
	}

	public function testApplicationDataInTheClearIsNeverDelivered() : void{
		//before the handshake, and after it
		$this->server->handle(self::record(Protocol::CONTENT_APPLICATION_DATA, 0, 1, "early"));
		$this->establish();
		$this->server->handle(self::record(Protocol::CONTENT_APPLICATION_DATA, 0, 2, "late"));
		$this->client->handle(self::record(Protocol::CONTENT_APPLICATION_DATA, 0, 2, "late"));

		self::assertSame([], $this->fromClient);
		self::assertSame([], $this->fromServer);
		$this->assertDataStillFlows();
	}

	public function testRecordOfAnEpochWithoutKeysIsDropped() : void{
		$this->establish();

		$this->server->handle(self::record(Protocol::CONTENT_APPLICATION_DATA, 2, 1, "another epoch"));
		$this->server->handle(self::record(Protocol::CONTENT_ALERT, 7, 1, chr(Protocol::ALERT_LEVEL_FATAL) . chr(Protocol::ALERT_INTERNAL_ERROR)));

		self::assertSame([], $this->fromClient);
		$this->assertDataStillFlows();
	}

	public function testRecordThatDoesNotAuthenticateIsDroppedAndCostsNothing() : void{
		$this->establish();

		//the highest sequence number there is: recorded as seen, it would make every real record look too old
		$this->server->handle(self::record(Protocol::CONTENT_APPLICATION_DATA, 1, 0xffffffffffff, random_bytes(40)));
		$this->server->handle(self::record(Protocol::CONTENT_APPLICATION_DATA, 1, 0xfffffffffffe, "short"));

		self::assertSame([], $this->toClient, "the server sent an alert for a record nobody signed");
		self::assertSame([], $this->fromClient);
		$this->assertDataStillFlows();
	}

	public function testHandshakeMessageInTheClearIsIgnoredOnceEstablished() : void{
		$this->establish();

		//an empty ServerHelloDone under every message sequence number the client could be waiting for
		for($sequence = 0; $sequence < 20; $sequence++){
			$message = chr(Protocol::HANDSHAKE_SERVER_HELLO_DONE) . "\x00\x00\x00" . pack("n", $sequence) . "\x00\x00\x00" . "\x00\x00\x00";
			$this->client->handle(self::record(Protocol::CONTENT_HANDSHAKE, 0, 200 + $sequence, $message));
		}

		self::assertSame([], $this->toServer, "the client sent its flight again");
		$this->assertDataStillFlows();
	}

	private static function record(int $type, int $epoch, int $sequence, string $fragment) : string{
		return (new Record($type, Protocol::VERSION_1_2, $epoch, $sequence, $fragment))->encode();
	}

	private function establish() : void{
		$this->client->start();
		$this->pump();

		self::assertTrue($this->client->isEstablished(), "client did not establish");
		self::assertTrue($this->server->isEstablished(), "server did not establish");
	}

	private function assertDataStillFlows() : void{
		self::assertTrue($this->client->isEstablished(), "the client is no longer established");
		self::assertTrue($this->server->isEstablished(), "the server is no longer established");

		$this->fromClient = [];
		$this->fromServer = [];
		$this->client->send("ping");
		$this->pump();
		$this->server->send("pong");
		$this->pump();

		self::assertSame(["ping"], $this->fromClient);
		self::assertSame(["pong"], $this->fromServer);
	}

	/**
	 * Shuttles datagrams between the two ends until neither has anything left to say.
	 */
	private function pump() : void{
		for($i = 0; $i < 64; $i++){
			if($this->toServer === [] && $this->toClient === []){
				return;
			}

			$inbound = $this->toServer;
			$this->toServer = [];
			foreach($inbound as $datagram){
				$this->server->handle($datagram);
			}

			$inbound = $this->toClient;
			$this->toClient = [];
			foreach($inbound as $datagram){
				$this->client->handle($datagram);
			}
		}

		self::fail("datagrams never settled");
	}
}
