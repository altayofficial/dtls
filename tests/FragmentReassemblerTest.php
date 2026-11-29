<?php

declare(strict_types=1);

namespace altay\dtls\tests;

use altay\dtls\FragmentReassembler;
use altay\dtls\HandshakeMessage;
use altay\dtls\Protocol;
use PHPUnit\Framework\TestCase;
use function memory_get_usage;
use function pack;
use function str_repeat;
use function strlen;
use function substr;

/**
 * The reassembler sees handshake fragments before anything about the peer has been verified, so
 * besides putting messages back together it has to keep what a fragment can ask for in check.
 */
final class FragmentReassemblerTest extends TestCase{

	private const TYPE = Protocol::HANDSHAKE_CLIENT_HELLO;

	private static function fragment(int $sequence, string $whole, int $offset, int $length) : HandshakeMessage{
		return new HandshakeMessage(self::TYPE, $sequence, substr($whole, $offset, $length), $offset, strlen($whole));
	}

	public function testFragmentsAreJoinedWhateverOrderTheyArriveIn() : void{
		$body = str_repeat("abcdefgh", 16);
		$reassembler = new FragmentReassembler();

		$reassembler->push(self::fragment(0, $body, 64, 64));
		self::assertSame([], $reassembler->drain(), "half a message must not be released");

		$reassembler->push(self::fragment(0, $body, 0, 64));
		$messages = $reassembler->drain();

		self::assertCount(1, $messages);
		self::assertSame($body, $messages[0]->body);
		self::assertSame(self::TYPE, $messages[0]->type);
	}

	public function testMessagesAreReleasedInSequence() : void{
		$reassembler = new FragmentReassembler();

		$reassembler->push(new HandshakeMessage(self::TYPE, 1, "second"));
		self::assertSame([], $reassembler->drain(), "a message must wait for the one before it");

		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "first"));
		$messages = $reassembler->drain();

		self::assertCount(2, $messages);
		self::assertSame("first", $messages[0]->body);
		self::assertSame("second", $messages[1]->body);
	}

	public function testFragmentAnnouncingAHugeMessageSetsNothingAside() : void{
		$reassembler = new FragmentReassembler();
		$before = memory_get_usage();

		//the length field of the header is 24 bits wide, and a fragment of one byte is enough to carry it
		for($sequence = 0; $sequence < 8; $sequence++){
			$reassembler->push(new HandshakeMessage(self::TYPE, $sequence, "x", 0, 0xffffff));
		}

		self::assertLessThan(1024 * 1024, memory_get_usage() - $before);
		self::assertSame([], $reassembler->drain());

		//the real message with that sequence number still gets through afterwards
		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "hello"));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame("hello", $messages[0]->body);
	}

	public function testFragmentsFarAheadOfTheHandshakeAreDropped() : void{
		$reassembler = new FragmentReassembler();
		$before = memory_get_usage();

		//each of these is small, but there are 65536 sequence numbers to open a buffer for
		for($sequence = 100; $sequence < 5100; $sequence++){
			$reassembler->push(new HandshakeMessage(self::TYPE, $sequence, "x", 0, 60000));
		}

		self::assertLessThan(4 * 1024 * 1024, memory_get_usage() - $before);
	}

	public function testEmptyFragmentsOfAMessageWithABodyAreDropped() : void{
		$body = str_repeat("abcdefgh", 8191) . "abcdefg";
		self::assertSame(65535, strlen($body));
		$reassembler = new FragmentReassembler();
		$before = memory_get_usage();

		//an empty fragment may sit at any offset of a message, so there are 65536 of them to keep
		//track of for each of the messages the reassembler is ready to take
		for($sequence = 0; $sequence < 16; $sequence++){
			for($offset = 0; $offset <= 65535; $offset++){
				$reassembler->push(new HandshakeMessage(self::TYPE, $sequence, "", $offset, 65535));
			}
		}

		self::assertLessThan(512 * 1024, memory_get_usage() - $before);
		self::assertSame([], $reassembler->drain());

		//the real message is not held back by them
		$reassembler->push(new HandshakeMessage(self::TYPE, 0, $body));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame($body, $messages[0]->body);
	}

	public function testMessageWithoutABodyIsReleased() : void{
		$reassembler = new FragmentReassembler();

		//ServerHelloDone is one of these: its only fragment is empty
		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "first"));
		$reassembler->push(new HandshakeMessage(Protocol::HANDSHAKE_SERVER_HELLO_DONE, 1, ""));
		$reassembler->push(new HandshakeMessage(self::TYPE, 2, "third"));
		$messages = $reassembler->drain();

		self::assertCount(3, $messages);
		self::assertSame(Protocol::HANDSHAKE_SERVER_HELLO_DONE, $messages[1]->type);
		self::assertSame("", $messages[1]->body);
		self::assertSame("third", $messages[2]->body);
	}

	public function testPiecesScatteredOverAMessageAreNotAllKept() : void{
		$body = str_repeat("abcdefgh", 8191) . "abcdefg";
		$reassembler = new FragmentReassembler();

		//the first of these opens its message, which is not what is measured here
		for($sequence = 0; $sequence < 4; $sequence++){
			$reassembler->push(self::fragment($sequence, $body, 0, 1));
		}
		$before = memory_get_usage();

		//one byte out of two never touches the one before it, so no two of them can be joined
		for($sequence = 0; $sequence < 4; $sequence++){
			for($offset = 2; $offset < 65535; $offset += 2){
				$reassembler->push(self::fragment($sequence, $body, $offset, 1));
			}
		}

		self::assertLessThan(512 * 1024, memory_get_usage() - $before);
		self::assertSame([], $reassembler->drain());

		//the message itself still gets through, in fragments that fill what lies between the pieces
		for($offset = 0; $offset < 65535; $offset += 1200){
			$reassembler->push(self::fragment(0, $body, $offset, 1200));
		}
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame($body, $messages[0]->body);
	}

	public function testPiecesWithHolesBetweenThemAreJoinedOnceTheHolesAreFilled() : void{
		$body = "";
		for($i = 0; $i < 512; $i++){
			$body .= pack("n", $i);
		}
		$reassembler = new FragmentReassembler();

		//eight fragments of 128 bytes: every other one first, from the last to the first, then the rest
		foreach([7, 5, 3, 1, 0, 2, 4] as $index){
			$reassembler->push(self::fragment(0, $body, $index * 128, 128));
			self::assertSame([], $reassembler->drain(), "a message with a hole in it must not be released");
		}
		//a fragment sent again with other bounds, lying across two that are already there
		$reassembler->push(self::fragment(0, $body, 100, 200));
		self::assertSame([], $reassembler->drain());

		$reassembler->push(self::fragment(0, $body, 6 * 128, 128));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame($body, $messages[0]->body);
	}

	public function testFragmentRunningPastItsMessageIsDropped() : void{
		$reassembler = new FragmentReassembler();

		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "overrun", 4, 8));
		self::assertSame([], $reassembler->drain());

		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "12345678"));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame("12345678", $messages[0]->body);
	}

	public function testFragmentDisagreeingOnTheMessageLengthIsDropped() : void{
		$body = "0123456789abcdef";
		$reassembler = new FragmentReassembler();

		$reassembler->push(self::fragment(0, $body, 0, 8));
		$reassembler->push(new HandshakeMessage(self::TYPE, 0, str_repeat("x", 32), 8, 40));
		self::assertSame([], $reassembler->drain());

		$reassembler->push(self::fragment(0, $body, 8, 8));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame($body, $messages[0]->body);
	}

	public function testFragmentDisagreeingOnTheMessageTypeIsDropped() : void{
		$body = "0123456789abcdef";
		$reassembler = new FragmentReassembler();

		$reassembler->push(self::fragment(0, $body, 0, 8));
		$reassembler->push(new HandshakeMessage(Protocol::HANDSHAKE_FINISHED, 0, substr($body, 8, 8), 8, strlen($body)));
		self::assertSame([], $reassembler->drain(), "a fragment of another type must not complete the message");

		$reassembler->push(self::fragment(0, $body, 8, 8));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame(self::TYPE, $messages[0]->type);
		self::assertSame($body, $messages[0]->body);
	}

	public function testBytesAlreadyHeldAreNotTakenAgain() : void{
		$body = "0123456789abcdef";
		$reassembler = new FragmentReassembler();

		$reassembler->push(self::fragment(0, $body, 0, 8));
		//lies inside what is held: nothing of it is new
		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "....", 2, strlen($body)));
		//half of it is held, half of it is new
		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "....89ab", 4, strlen($body)));
		self::assertSame([], $reassembler->drain());

		$reassembler->push(self::fragment(0, $body, 12, 4));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame($body, $messages[0]->body);
	}

	public function testFragmentsOfOneByteDoNotEachLeaveAnEntryBehind() : void{
		$body = str_repeat("abcdefgh", 8191) . "abcdefg";
		$reassembler = new FragmentReassembler();
		$before = memory_get_usage();

		//every byte but the first, from the last one down, so that none of them follows what is held
		for($sequence = 0; $sequence < 4; $sequence++){
			for($offset = 65534; $offset > 0; $offset--){
				$reassembler->push(self::fragment($sequence, $body, $offset, 1));
			}
		}

		//the four messages are 256 KiB by themselves
		self::assertLessThan(512 * 1024, memory_get_usage() - $before);
		self::assertSame([], $reassembler->drain());

		$reassembler->push(self::fragment(0, $body, 0, 1));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame($body, $messages[0]->body);
	}

	public function testBytesArrivingInSeveralPlacesAtOnceComeBackInOrder() : void{
		$body = "";
		for($i = 0; $i < 1000; $i++){
			$body .= pack("n", $i);
		}
		$reassembler = new FragmentReassembler();

		//eight stretches of 250 bytes, each filled one byte at a time from its end, a byte of each in turn
		for($step = 249; $step >= 0; $step--){
			for($stretch = 0; $stretch < 8; $stretch++){
				self::assertSame([], $reassembler->drain());
				$reassembler->push(self::fragment(0, $body, $stretch * 250 + $step, 1));
			}
		}

		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame($body, $messages[0]->body);
	}
}
